"""The locked dependencies against known vulnerabilities (Arvaken's code audit of 29 November 2026, F4).

    python3 scripts/ci_audit.py python    # uv.lock, every extra, by pip-audit against PyPI's and OSV's advisories

Each finding is an advisory id and the package it is in. A finding listed in `scripts/audit-triage.json` is
printed as triaged, with its suggested action, and does not fail the run; a finding not listed fails it, so a new
advisory, or a lock change that brings one in, is seen the week it appears. A listed finding the audit no longer reports
is named, so the list is pruned once a version moves. Nothing here changes a version: bumps are a founder's call.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
TRIAGE = REPO / "scripts" / "audit-triage.json"
PIP_AUDIT = "pip-audit==2.10.1"


def python_findings(run=subprocess.run) -> set[tuple[str, str]]:
    """(advisory, package) for each vulnerability pip-audit finds in uv.lock's packages, the kit itself left out."""
    with tempfile.TemporaryDirectory() as tmp:
        req, out = Path(tmp) / "requirements.txt", Path(tmp) / "audit.json"
        run(["uv", "export", "--frozen", "--all-extras", "--no-hashes", "--no-emit-project",
             "--format", "requirements-txt", "-q", "-o", str(req)], cwd=REPO, check=True)
        done = run(["uvx", PIP_AUDIT, "-r", str(req), "--no-deps", "--disable-pip", "--progress-spinner", "off",
                    "-f", "json", "-o", str(out)], cwd=REPO)
        if not out.exists():
            raise SystemExit(f"pip-audit gave no answer (exit {done.returncode})")
        report = json.loads(out.read_text(encoding="utf-8"))
    return {(v["id"], d["name"].lower()) for d in report["dependencies"] for v in d.get("vulns", [])}


def compare(kind: str, found: set[tuple[str, str]], triage: dict) -> tuple[list[str], int]:
    """The lines to print, and the exit code: 1 when a finding is not in the triage list."""
    listed = {(t["advisory"], t["package"].lower()): t for t in triage.get(kind, [])}
    lines, new = [], sorted(found - set(listed))
    for key in sorted(found & set(listed)):
        t = listed[key]
        lines.append(f"TRIAGED  {key[1]} {key[0]}: {t['action']}")
    for advisory, package in new:
        lines.append(f"NEW      {package} {advisory}: not in scripts/audit-triage.json; triage it")
    for advisory, package in sorted(set(listed) - found):
        lines.append(f"GONE     {package} {advisory}: no longer reported; take it out of the triage list")
    lines.append(f"{kind}: {len(found)} finding(s), {len(new)} new")
    return lines, 1 if new else 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv != ["python"]:
        print(__doc__, file=sys.stderr)
        return 2
    kind = argv[0]
    found = python_findings()
    lines, code = compare(kind, found, json.loads(TRIAGE.read_text(encoding="utf-8")))
    print("\n".join(lines))
    return code


if __name__ == "__main__":
    sys.exit(main())
