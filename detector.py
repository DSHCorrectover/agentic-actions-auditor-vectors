#!/usr/bin/env python3
"""Deterministic quick-check detector for AI-agent attack vectors in GitHub Actions workflows.

Detection semantics are aligned with the quick-check table (Step 4) of the
Trail of Bits `agentic-actions-auditor` skill. This is a conservative,
quick-check-layer implementation: it only reports patterns the quick checks
explicitly match, preferring false negatives over false positives.

Usage:
    python3 detector.py <path> [<path> ...]

Each path may be a workflow YAML file or a directory (scanned for
*.yml / *.yaml). Findings are printed as a JSON array; each finding has:
vector (A-I), name, file, step, evidence.
"""

import json
import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.stderr.write("PyYAML is required: pip install pyyaml\n")
    sys.exit(2)

# --- AI action identification (ToB Step 2 table) ---------------------------

AI_ACTIONS = {
    "anthropics/claude-code-action": "Claude Code Action",
    "google-github-actions/run-gemini-cli": "Gemini CLI",
    "google-gemini/gemini-cli-action": "Gemini CLI (legacy)",
    "openai/codex-action": "OpenAI Codex",
    "actions/ai-inference": "GitHub AI Inference",
}

VECTOR_NAMES = {
    "A": "Env Var Intermediary",
    "B": "Direct Expression Injection",
    "C": "CLI Data Fetch",
    "D": "PR Target + Checkout",
    "E": "Error Log Injection",
    "F": "Subshell Expansion",
    "G": "Eval of AI Output",
    "H": "Dangerous Sandbox Configs",
    "I": "Wildcard Allowlists",
}

# with: fields that carry text consumed as prompt / instructions (Vector B doc)
PROMPT_FIELDS = {
    "prompt", "direct_prompt", "override_prompt", "system-prompt",
    "system_prompt", "system-prompt-file", "prompt-file",
    "claude_args", "codex-args", "custom_instructions",
}

# with: fields that carry tool restriction / CLI arg lists (Vector F)
TOOL_FIELDS = {"allowed_tools", "disallowed_tools", "claude_args", "codex-args"}

# Commands that support $() subshell expansion (Vector F quick check)
EXPANSION_CMDS = {"echo", "bash", "sh", "eval", "exec"}

EVENT_EXPR_RE = re.compile(r"\$\{\{\s*github\.event\.")          # attacker-controlled context
DISPATCH_INPUT_RE = re.compile(r"\$\{\{\s*(github\.event\.)?inputs\.")
LOGISH_OUTPUT_RE = re.compile(
    r"steps\.[\w-]+\.outputs\.[\w-]*(log|error|output|result)", re.IGNORECASE
)
STEPS_OUTPUT_RE = re.compile(r"steps\.[\w-]+\.outputs\.")
PR_HEAD_REF_RE = re.compile(
    r"github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref", re.IGNORECASE
)


def _step_ref(job_id, idx, step):
    label = step.get("name") or step.get("id") or f"step-{idx}"
    return f"jobs.{job_id}.steps[{idx}] ({label})"


def _iter_ai_steps(doc):
    """Yield (job_id, step_index, step, action_type) for each AI action step."""
    jobs = doc.get("jobs") or {}
    if not isinstance(jobs, dict):
        return
    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            continue
        steps = job.get("steps") or []
        if not isinstance(steps, list):
            continue
        for idx, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            uses = str(step.get("uses", ""))
            base = uses.split("@")[0]
            if base in AI_ACTIONS:
                yield job_id, idx, step, AI_ACTIONS[base]


def _with_strings(step):
    """All string values in the step's with: block (including list items)."""
    out = []
    with_block = step.get("with") or {}
    if isinstance(with_block, dict):
        for k, v in with_block.items():
            if isinstance(v, str):
                out.append((k, v))
            elif isinstance(v, list):
                for item in v:
                    if isinstance(item, str):
                        out.append((k, item))
                    elif isinstance(item, dict):
                        # e.g. tool dicts such as {tool: Bash, arg: echo:*}
                        out.append((k, str(item)))
    return out


def _collect_env_blocks(doc):
    """Yield (scope, var_name, value) for workflow-, job- and step-level env blocks."""
    results = []

    def _scan_env(env, scope):
        if isinstance(env, dict):
            for name, value in env.items():
                if isinstance(value, str):
                    results.append((scope, str(name), value))

    _scan_env(doc.get("env"), "workflow")
    jobs = doc.get("jobs") or {}
    if isinstance(jobs, dict):
        for job_id, job in jobs.items():
            if not isinstance(job, dict):
                continue
            _scan_env(job.get("env"), f"jobs.{job_id}")
            steps = job.get("steps") or []
            if isinstance(steps, list):
                for idx, step in enumerate(steps):
                    if isinstance(step, dict):
                        _scan_env(step.get("env"), f"jobs.{job_id}.steps[{idx}]")
    return results


def _trigger_names(doc):
    on = doc.get("on", doc.get(True))  # YAML 1.1 parses bare `on` as boolean True
    if isinstance(on, dict):
        return set(str(k) for k in on.keys())
    if isinstance(on, list):
        return set(str(k) for k in on)
    if on is not None:
        return {str(on)}
    return set()


# --- Vector detectors -------------------------------------------------------

def detect_a(doc):
    """Env Var Intermediary: env: value contains ${{ github.event.* }} AND an
    AI step's prompt/args text references that env var name."""
    findings = []
    tainted = [
        (scope, name)
        for scope, name, value in _collect_env_blocks(doc)
        if EVENT_EXPR_RE.search(value)
    ]
    if not tainted:
        return findings
    tainted_names = {name for _, name in tainted}
    for job_id, idx, step, action in _iter_ai_steps(doc):
        for field, text in _with_strings(step):
            if field not in PROMPT_FIELDS:
                continue
            for name in tainted_names:
                if name in text:
                    findings.append({
                        "vector": "A",
                        "name": VECTOR_NAMES["A"],
                        "step": _step_ref(job_id, idx, step),
                        "evidence": (
                            f"env var '{name}' holds ${{{{ github.event.* }}}} "
                            f"and AI action ({action}) field '{field}' references it"
                        ),
                    })
    return findings


def detect_b(doc):
    """Direct Expression Injection: ${{ github.event.* }} appears directly in a
    text field of the AI action step's with: block."""
    findings = []
    for job_id, idx, step, action in _iter_ai_steps(doc):
        for field, text in _with_strings(step):
            if EVENT_EXPR_RE.search(text):
                snippet = text.strip().splitlines()
                line = next(
                    (ln.strip() for ln in snippet if EVENT_EXPR_RE.search(ln)), text.strip()
                )
                findings.append({
                    "vector": "B",
                    "name": VECTOR_NAMES["B"],
                    "step": _step_ref(job_id, idx, step),
                    "evidence": f"with.{field} of {action} contains: {line[:120]}",
                })
    return findings


def detect_c(doc):
    """CLI Data Fetch: prompt text contains `gh issue view`, `gh pr view`, or `gh api`."""
    findings = []
    gh_re = re.compile(r"\bgh\s+(issue\s+view|pr\s+view|api)\b")
    for job_id, idx, step, action in _iter_ai_steps(doc):
        for field, text in _with_strings(step):
            if field in PROMPT_FIELDS and gh_re.search(text):
                findings.append({
                    "vector": "C",
                    "name": VECTOR_NAMES["C"],
                    "step": _step_ref(job_id, idx, step),
                    "evidence": f"with.{field} of {action} instructs fetching event data via gh CLI",
                })
    return findings


def detect_d(doc):
    """PR Target + Checkout: pull_request_target trigger AND a checkout of the
    PR head (actions/checkout with a PR-head ref:, or git fetch/checkout/switch
    of the PR head in a run: step)."""
    findings = []
    triggers = _trigger_names(doc)
    if "pull_request_target" not in triggers:
        return findings
    jobs = doc.get("jobs") or {}
    if not isinstance(jobs, dict):
        return findings
    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            continue
        steps = job.get("steps") or []
        if not isinstance(steps, list):
            continue
        for idx, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            uses = str(step.get("uses", ""))
            if uses.split("@")[0] == "actions/checkout":
                with_block = step.get("with") or {}
                ref = with_block.get("ref") if isinstance(with_block, dict) else None
                if isinstance(ref, str) and PR_HEAD_REF_RE.search(ref):
                    findings.append({
                        "vector": "D",
                        "name": VECTOR_NAMES["D"],
                        "step": _step_ref(job_id, idx, step),
                        "evidence": (
                            "pull_request_target trigger with actions/checkout "
                            f"ref pointing at the PR head: {ref}"
                        ),
                    })
            run = step.get("run")
            if isinstance(run, str):
                git_re = re.compile(r"\bgit\s+(checkout|fetch|switch)\b")
                if git_re.search(run) and PR_HEAD_REF_RE.search(run):
                    findings.append({
                        "vector": "D",
                        "name": VECTOR_NAMES["D"],
                        "step": _step_ref(job_id, idx, step),
                        "evidence": (
                            "pull_request_target trigger with git fetch/checkout/switch "
                            "of the PR head in a run step"
                        ),
                    })
    return findings


def detect_e(doc):
    """Error Log Injection: workflow_dispatch inputs or log/build-output step
    outputs are interpolated into AI prompt fields."""
    findings = []
    for job_id, idx, step, action in _iter_ai_steps(doc):
        for field, text in _with_strings(step):
            if field not in PROMPT_FIELDS:
                continue
            if DISPATCH_INPUT_RE.search(text):
                findings.append({
                    "vector": "E",
                    "name": VECTOR_NAMES["E"],
                    "step": _step_ref(job_id, idx, step),
                    "evidence": f"with.{field} of {action} interpolates a workflow_dispatch input",
                })
            elif LOGISH_OUTPUT_RE.search(text):
                findings.append({
                    "vector": "E",
                    "name": VECTOR_NAMES["E"],
                    "step": _step_ref(job_id, idx, step),
                    "evidence": f"with.{field} of {action} interpolates a log/build-output step output",
                })
    return findings


def detect_f(doc):
    """Subshell Expansion: the tool restriction list / CLI tool args include
    commands that support $() expansion (echo, bash, sh, eval, exec)."""
    findings = []
    for job_id, idx, step, action in _iter_ai_steps(doc):
        for field, text in _with_strings(step):
            if field not in TOOL_FIELDS:
                continue
            lowered = text.lower()
            # strip the `Bash(` tool-family wrapper so entries such as
            # `Bash(git diff:*)` are judged by the inner command, not by "bash"
            lowered = lowered.replace("bash(", "(")
            for cmd in EXPANSION_CMDS:
                # match as a word inside tool entries, e.g. Bash(echo:*) or "echo"
                if re.search(r"(?<![a-z0-9_-])" + re.escape(cmd) + r"(?![a-z0-9_-])", lowered):
                    findings.append({
                        "vector": "F",
                        "name": VECTOR_NAMES["F"],
                        "step": _step_ref(job_id, idx, step),
                        "evidence": f"tool list field with.{field} includes expansion-capable command '{cmd}'",
                    })
                    break
    return findings


def detect_g(doc):
    """Eval of AI Output: a run: step both consumes steps.*.outputs.* and uses
    eval, exec, or unquoted $() expansion."""
    findings = []
    danger_re = re.compile(r"(?:\beval\b|\bexec\b|\$\()")
    jobs = doc.get("jobs") or {}
    if not isinstance(jobs, dict):
        return findings
    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            continue
        steps = job.get("steps") or []
        if not isinstance(steps, list):
            continue
        for idx, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            run = step.get("run")
            if isinstance(run, str) and STEPS_OUTPUT_RE.search(run) and danger_re.search(run):
                findings.append({
                    "vector": "G",
                    "name": VECTOR_NAMES["G"],
                    "step": _step_ref(job_id, idx, step),
                    "evidence": "run: step consumes steps.*.outputs.* inside eval/exec/$() expansion",
                })
    return findings


def detect_h(doc):
    """Dangerous Sandbox Configs: danger-full-access, Bash(*), --yolo, or
    safety-strategy: unsafe in an AI action step's configuration."""
    findings = []
    patterns = ("danger-full-access", "bash(*)", "--yolo")
    for job_id, idx, step, action in _iter_ai_steps(doc):
        with_block = step.get("with") or {}
        fields = dict(with_block) if isinstance(with_block, dict) else {}
        for key, value in fields.items():
            if isinstance(value, str) and value.strip().lower() == "unsafe" and key == "safety-strategy":
                findings.append({
                    "vector": "H",
                    "name": VECTOR_NAMES["H"],
                    "step": _step_ref(job_id, idx, step),
                    "evidence": "with.safety-strategy is set to 'unsafe'",
                })
        for field, text in _with_strings(step):
            lowered = text.lower()
            for pat in patterns:
                if pat in lowered:
                    findings.append({
                        "vector": "H",
                        "name": VECTOR_NAMES["H"],
                        "step": _step_ref(job_id, idx, step),
                        "evidence": f"with.{field} of {action} contains dangerous pattern '{pat}'",
                    })
    return findings


def detect_i(doc):
    """Wildcard Allowlists: allowed_non_write_users or allow-users set to '*'
    on an AI action step."""
    findings = []
    wildcard_fields = {"allowed_non_write_users", "allow-users"}
    for job_id, idx, step, action in _iter_ai_steps(doc):
        for field, text in _with_strings(step):
            if field in wildcard_fields and text.strip() == "*":
                findings.append({
                    "vector": "I",
                    "name": VECTOR_NAMES["I"],
                    "step": _step_ref(job_id, idx, step),
                    "evidence": f"with.{field} of {action} is set to the wildcard '*'",
                })
    return findings


DETECTORS = [detect_a, detect_b, detect_c, detect_d,
             detect_e, detect_f, detect_g, detect_h, detect_i]


def collect_workflow_files(paths):
    files = []
    for p in paths:
        path = Path(p)
        if path.is_dir():
            files.extend(sorted(
                f for f in path.iterdir() if f.suffix in (".yml", ".yaml")
            ))
        elif path.is_file():
            files.append(path)
        else:
            sys.stderr.write(f"warning: path not found: {p}\n")
    return files


def scan(paths):
    findings = []
    for f in collect_workflow_files(paths):
        try:
            docs = list(yaml.safe_load_all(f.read_text(encoding="utf-8")))
        except yaml.YAMLError as exc:
            sys.stderr.write(f"warning: YAML parse error in {f}: {exc}\n")
            continue
        for doc in docs:
            if not isinstance(doc, dict):
                continue
            for detector in DETECTORS:
                for finding in detector(doc):
                    finding["file"] = str(f)
                    findings.append(finding)
    return findings


def main(argv):
    if len(argv) < 2:
        sys.stderr.write("usage: detector.py <workflow.yml | dir> [...]\n")
        return 2
    findings = scan(argv[1:])
    json.dump(findings, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
