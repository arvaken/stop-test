"""The files a pull request changes, scanned for secrets against .secrets.baseline (Arvaken's code audit of 29 November 2026, F4).

    python3 scripts/ci_secret_scan.py <base commit>

detect-secrets-hook exits 1 when it finds a secret the baseline does not hold, and 3 when it only moved the baseline's
line numbers for the files it read, which is no finding.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCANNER = "detect-secrets==1.5.0"


def changed(base: str, run=subprocess.run) -> list[str]:
    out = run(["git", "diff", "--name-only", "--diff-filter=ACMR", f"{base}...HEAD"], cwd=REPO, check=True,
              capture_output=True, text=True).stdout
    return [p for p in out.splitlines() if p and (REPO / p).is_file()]


def excluded(paths: list[str]) -> list[str]:
    baseline = json.loads((REPO / ".secrets.baseline").read_text(encoding="utf-8"))
    patterns = [p for f in baseline["filters_used"] if f["path"].endswith("should_exclude_file") for p in f["pattern"]]
    return [p for p in paths if not any(re.search(rx, p) for rx in patterns)]


def main(argv: list[str]) -> int:
    paths = excluded(changed(argv[0] if argv else "origin/main"))
    if not paths:
        print("no changed file to scan")
        return 0
    done = subprocess.run(["uvx", "--from", SCANNER, "detect-secrets-hook", "--baseline", ".secrets.baseline",
                           *paths], cwd=REPO)
    print(f"scanned {len(paths)} changed file(s): " + ("a secret the baseline does not hold was found"
                                                         if done.returncode == 1 else "nothing new"))
    return 1 if done.returncode == 1 else (0 if done.returncode in (0, 3) else done.returncode)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
