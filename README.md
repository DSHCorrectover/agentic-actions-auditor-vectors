# agentic-actions-auditor-vectors

An independent, self-contained, replayable vector set plus a deterministic
quick-check detector for auditing GitHub Actions workflows that invoke AI
coding agents (Claude Code Action, Gemini CLI, OpenAI Codex, GitHub AI
Inference).

## Purpose

The detection semantics in this repository originate from the Trail of Bits
skill [`agentic-actions-auditor`](https://github.com/trailofbits/skills)
(path `plugins/agentic-actions-auditor/`). That skill performs semantic,
LLM-driven review, which is powerful but not reproducible byte-for-byte. This
repository provides a complement to it:

- **A fixed vector group**: 9 attack vectors (A-I), each with one positive
  (vulnerable) and one negative (clean) GitHub Actions workflow, written as
  realistic, runnable-style workflow files.
- **A deterministic detector** (`detector.py`): a pure-Python implementation of
  the quick-check layer of each vector, strictly aligned with the quick-check
  table in Step 4 of the Trail of Bits skill.
- **A discrimination self-test** (`run_tests.py`): asserts that every positive
  vector is detected and every negative vector is clean, so any change to the
  detector is gated by regression.

Together these serve as a deterministic regression baseline for the skill:
any semantic or tooling change to the audit logic can be replayed against the
fixed vectors with identical, reproducible results.

## Attribution and provenance

- Detection semantics for vectors A-I are derived from the quick-check table
  (Step 4) and the vector reference documents of the Trail of Bits
  `agentic-actions-auditor` skill (repository
  [trailofbits/skills](https://github.com/trailofbits/skills),
  `plugins/agentic-actions-auditor/`). All credit for the vector taxonomy and
  the detection heuristics belongs to Trail of Bits.
- This repository is an independent implementation and fixed-vector corpus
  built on top of those published semantics; it is not affiliated with, nor
  endorsed by, Trail of Bits.
- License for this repository: Apache-2.0 (also distributable under MIT at the
  downstream consumer's choice). The upstream skill's own licensing terms
  continue to govern its original content.

## Repository layout

| Path | Description |
|------|-------------|
| `detector.py` | Deterministic quick-check detector. Accepts workflow files or directories; emits JSON findings (`vector`, `name`, `file`, `step`, `evidence`). |
| `vectors/vector-<A-I>-positive.yml` | One vulnerable workflow per vector (must trigger its vector). |
| `vectors/vector-<A-I>-negative.yml` | Clean counterpart per vector (must trigger zero findings of any vector). |
| `run_tests.py` | Discrimination self-test over all 18 vectors; exit 0/1. |
| `ci.yml` | CI workflow running the self-test and an artifact inventory check on every push. |

## Detection logic per vector

| Vector | Detector summary |
|--------|------------------|
| A — Env Var Intermediary | Any `env:` block (workflow/job/step level) whose value contains `${{ github.event.* }}`, and an AI action step's prompt-like field referencing that env var name. |
| B — Direct Expression Injection | `${{ github.event.* }}` appearing directly in any string field of an AI action step's `with:` block. |
| C — CLI Data Fetch | `gh issue view`, `gh pr view`, or `gh api` appearing in a prompt-like `with:` field of an AI action step. |
| D — PR Target + Checkout | `pull_request_target` trigger combined with `actions/checkout` whose `ref:` points at the PR head (`github.event.pull_request.head.sha` / `.head.ref` / `github.head_ref`), or a `git checkout/fetch/switch` of the PR head in a `run:` step. |
| E — Error Log Injection | A workflow_dispatch input (`${{ inputs.* }}` / `${{ github.event.inputs.* }}`) or a log/error-shaped step output interpolated into a prompt-like field. |
| F — Subshell Expansion | Tool restriction fields (`allowed_tools`, `claude_args`, `codex-args`, ...) containing an expansion-capable command (`echo`, `bash`, `sh`, `eval`, `exec`), judged on the inner command of `Bash(...)`-style entries. |
| G — Eval of AI Output | A `run:` step that both consumes `steps.*.outputs.*` and uses `eval`, `exec`, or unquoted `$()` expansion. |
| H — Dangerous Sandbox Configs | `sandbox: danger-full-access`, a literal `Bash(*)`, `--yolo`, or `safety-strategy: unsafe` in an AI action step's `with:` block. |
| I — Wildcard Allowlists | `allowed_non_write_users: "*"` or `allow-users: "*"` on an AI action step. |

## Scope and boundary statement

This detector implements **only the quick-check layer** of the Trail of Bits
detection semantics. It is deliberately a strict subset:

- It is intentionally conservative: it reports only what the quick checks
  explicitly match, preferring false negatives over false positives.
- Vectors A, C, E, and G additionally require semantic review for complete
  coverage (e.g. indirect env-var plumbing through composite actions, runtime
  data fetches phrased differently, log content reaching prompts via files
  rather than expressions, or multi-hop output flows). This detector does not
  attempt those judgments; use the full Trail of Bits skill for semantic
  analysis.
- Cross-file resolution (composite actions, reusable workflows) and severity
  scoring are out of scope for this detector.
- Vector B negative fixtures demonstrate the boundary: `${{ github.repository }}`
  is a safe, non-attacker-controlled context and is never reported.

## Usage

```bash
# Scan a checkout's workflows
python3 detector.py /path/to/repo/.github/workflows

# Scan individual files
python3 detector.py workflow1.yml workflow2.yml

# Run the discrimination self-test (18 vectors)
python3 run_tests.py
```

Output is a JSON array of findings:

```json
{
  "vector": "B",
  "name": "Direct Expression Injection",
  "file": "vectors/vector-b-positive.yml",
  "step": "jobs.label.steps[0] (Suggest labels with Codex)",
  "evidence": "with.prompt of OpenAI Codex contains: ${{ github.event.issue.body }}"
}
```
