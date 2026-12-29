#!/usr/bin/env python3
"""Discrimination self-test for the deterministic vector detector.

Runs detector.py over all 18 fixed vectors and asserts:
  - every positive vector triggers at least one finding of its own letter;
  - every negative vector triggers zero findings of ANY vector.

Exit 0 on success, exit 1 on any failure.
"""

import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent
VECTORS = REPO / "vectors"
DETECTOR = REPO / "detector.py"

LETTERS = list("ABCDEFGHI")


def run_detector(paths):
    proc = subprocess.run(
        [sys.executable, str(DETECTOR)] + [str(p) for p in paths],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        raise RuntimeError(f"detector exited with code {proc.returncode}")
    return json.loads(proc.stdout)


def main():
    missing = [
        f"vector-{letter}-{kind}.yml"
        for letter in LETTERS
        for kind in ("positive", "negative")
        if not (VECTORS / f"vector-{letter}-{kind}.yml").exists()
    ]
    if missing:
        print(f"FAIL: missing vector files: {', '.join(missing)}")
        return 1

    files = sorted(VECTORS.glob("*.yml"))
    findings = run_detector(files)
    by_file = {}
    for f in findings:
        by_file.setdefault(Path(f["file"]).name, []).append(f)

    failures = []
    for letter in LETTERS:
        pos = f"vector-{letter}-positive.yml"
        neg = f"vector-{letter}-negative.yml"

        pos_hits = [f for f in by_file.get(pos, []) if f["vector"] == letter]
        if not pos_hits:
            failures.append(f"{pos}: expected >=1 finding of vector {letter}, got 0")
        else:
            print(f"PASS  {pos}: {len(pos_hits)} finding(s) of vector {letter}")

        neg_hits = by_file.get(neg, [])
        if neg_hits:
            detail = ", ".join(f"{f['vector']}" for f in neg_hits)
            failures.append(f"{neg}: expected 0 findings of any vector, got [{detail}]")
        else:
            print(f"PASS  {neg}: 0 findings")

    if failures:
        print()
        for line in failures:
            print(f"FAIL  {line}")
        print(f"\nRESULT: {len(failures)} failure(s)")
        return 1

    print(f"\nRESULT: all {len(LETTERS)} positive vectors detected, "
          f"all {len(LETTERS)} negative vectors clean (18/18 files)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
