"""The drill as one pasted line in AWS CloudShell (Arvaken's back-end brief, P4): the archive is built from pinned inputs
only, the same bytes each time; the line's script refuses an archive that does not match its fingerprint before
anything runs; and it leaves nothing behind it, on success, on failure, or interrupted."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import os
import signal
import subprocess
import tarfile
import time
import zipfile
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location(
    "package_cloudshell", Path(__file__).resolve().parents[1] / "scripts" / "package_cloudshell.py")
pc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pc)

# A stand-in for CPython: python/bin/python3 is a shell script that records its arguments, and sleeps where asked.
STUB = """#!/usr/bin/env bash
if [ -n "${DRILL_SLEEP:-}" ]; then trap 'echo interrupted >> "$DRILL_MARK"; exit 130' INT TERM HUP; fi
echo "$@" > "$DRILL_MARK"
if [ -n "${DRILL_SLEEP:-}" ]; then (trap '' INT TERM HUP; exec sleep "$DRILL_SLEEP") & wait; fi
exit "${DRILL_EXIT:-0}"
"""


def a_tar_gz(files: dict[str, tuple[bytes, int]]) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:gz") as tar:
        for name, (body, mode) in files.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(body), mode
            tar.addfile(info, io.BytesIO(body))
    return raw.getvalue()


def a_wheel(files: dict[str, bytes]) -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as z:
        for name, body in files.items():
            z.writestr(name, body)
    return raw.getvalue()


PYTHON = a_tar_gz({"python/bin/python3": (STUB.encode(), 0o755), "python/lib/os.py": (b"", 0o644)})
PIN = hashlib.sha256(PYTHON).hexdigest()
BOTO = a_wheel({"boto3/__init__.py": b"# boto3"})
KIT = ("arvaken_stop_test-0.9.0-py3-none-any.whl", a_wheel({"arvaken_stop_test/__init__.py": b"# kit"}))


def exported(*wheels: bytes) -> str:
    hashes = " ".join(f"--hash=sha256:{hashlib.sha256(w).hexdigest()}" for w in wheels)
    return f"boto3==1.0.0 \\\n    {hashes}\n    # via arvaken-stop-test\n"


def built() -> bytes:
    return pc.build(PYTHON, {"boto3-1.0.0-py3-none-any.whl": BOTO}, exported(BOTO), KIT, pinned=PIN)


# ---- the archive -----------------------------------------------------------------------------------------------------
def test_the_archive_is_the_same_bytes_each_time_and_holds_python_and_every_package_under_one_folder():
    archive = built()
    assert archive == built()
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        names = tar.getnames()
        assert all(m.mtime == 0 and m.uid == 0 for m in tar.getmembers())
    assert names == sorted(names)
    assert {"arvaken-drill/python/bin/python3", "arvaken-drill/site/boto3/__init__.py",
            "arvaken-drill/site/arvaken_stop_test/__init__.py"} <= set(names)
    assert all(n.startswith("arvaken-drill/") for n in names)


def test_a_wheel_the_requirements_do_not_pin_or_that_hashes_otherwise_is_refused():
    with pytest.raises(pc.Refused, match="does not hash"):
        pc.build(PYTHON, {"boto3-1.0.0-py3-none-any.whl": a_wheel({"boto3/__init__.py": b"# changed"})},
                 exported(BOTO), KIT, pinned=PIN)
    with pytest.raises(pc.Refused, match="not a package"):
        pc.build(PYTHON, {"boto3-1.0.0-py3-none-any.whl": BOTO, "evil-1.0-py3-none-any.whl": BOTO},
                 exported(BOTO), KIT, pinned=PIN)
    with pytest.raises(pc.Refused, match="no wheel for boto3"):
        pc.build(PYTHON, {}, exported(BOTO), KIT, pinned=PIN)


def test_only_the_pinned_cpython_is_packed():
    with pytest.raises(pc.Refused, match="PYTHON_SHA256"):
        pc.build(PYTHON, {"boto3-1.0.0-py3-none-any.whl": BOTO}, exported(BOTO), KIT)


def test_the_script_pins_the_archive_on_this_release():
    text = pc.script("0.9.0", "b" * 64)
    assert f'ARCHIVE_URL="{pc.RELEASES}/v0.9.0/stop-test-0.9.0-cloudshell-x86_64-linux.tar.gz"' in text
    assert 'ARCHIVE_SHA256="' + "b" * 64 + '"' in text and "@" not in text.split("\n", 3)[3].split("set -euo")[0]
    with pytest.raises(pc.Refused):
        pc.script("0.9", "b" * 64)


# ---- the line's script, run as CloudShell runs it (a Linux shell: not on Windows) ------------------------------------
LINUX_SHELL = pytest.mark.skipif(os.name == "nt", reason="the line's script runs in AWS CloudShell, a Linux shell")


def a_drill(tmp_path: Path, archive: bytes, *, pin: str | None = None) -> tuple[Path, Path]:
    served = tmp_path / "served" / "kit.tar.gz"
    served.parent.mkdir()
    served.write_bytes(archive)
    text = pc.script("0.9.0", pin or hashlib.sha256(archive).hexdigest())
    text = text.replace(f"{pc.RELEASES}/v0.9.0/{pc.archive_name('0.9.0')}", served.as_uri())
    drill = tmp_path / "arvaken-drill.sh"
    drill.write_text(text)
    return drill, tmp_path / "mark"


def run_drill(drill: Path, mark: Path, *args: str, env: dict | None = None, tmp: Path) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", str(drill), *args], capture_output=True, text=True, timeout=60, check=False,
                          env={**os.environ, "DRILL_MARK": str(mark), "TMPDIR": str(tmp), **(env or {})})


@pytest.fixture()
def tmpdir_of_its_own(tmp_path):
    t = tmp_path / "tmp"
    t.mkdir()
    return t


@LINUX_SHELL
def test_the_kit_runs_with_the_lines_arguments_and_leaves_nothing_behind(tmp_path, tmpdir_of_its_own):
    drill, mark = a_drill(tmp_path, built())
    done = run_drill(drill, mark, "aws", "run", "--stop", "arn:aws:iam::111122223333:policy/s", "--region",
                     "eu-central-1", "--quick", tmp=tmpdir_of_its_own)
    assert done.returncode == 0, done.stderr
    said = mark.read_text().split()
    assert said[:2] == ["-I", "-B"] and said[-7:] == ["aws", "run", "--stop", "arn:aws:iam::111122223333:policy/s",
                                                     "--region", "eu-central-1", "--quick"]
    assert list(tmpdir_of_its_own.iterdir()) == [] and not drill.exists()


@LINUX_SHELL
def test_a_tampered_archive_is_refused_before_anything_runs(tmp_path, tmpdir_of_its_own):
    archive = built()
    drill, mark = a_drill(tmp_path, archive[:-1] + bytes([archive[-1] ^ 1]), pin=hashlib.sha256(archive).hexdigest())
    done = run_drill(drill, mark, "aws", "run", "--region", "eu-central-1", tmp=tmpdir_of_its_own)
    assert done.returncode == 3 and "does not match the fingerprint" in done.stderr
    assert not mark.exists() and list(tmpdir_of_its_own.iterdir()) == []


@LINUX_SHELL
def test_a_failed_run_keeps_its_exit_code_and_still_leaves_nothing(tmp_path, tmpdir_of_its_own):
    drill, mark = a_drill(tmp_path, built())
    done = run_drill(drill, mark, "aws", "run", env={"DRILL_EXIT": "4"}, tmp=tmpdir_of_its_own)
    assert done.returncode == 4 and list(tmpdir_of_its_own.iterdir()) == []


@LINUX_SHELL
def test_with_no_arguments_it_runs_nothing():
    done = subprocess.run(["bash", "-c", pc.script("0.9.0", "c" * 64)], capture_output=True, text=True, timeout=30,
                          check=False)
    assert done.returncode == 2 and "needs the line from the Arvaken app" in done.stderr


@LINUX_SHELL
@pytest.mark.parametrize("sig", ["SIGTERM", "SIGHUP"])
def test_a_closed_session_waits_for_the_kit_to_finish_its_clean_up_then_removes_its_folder(tmp_path, tmpdir_of_its_own,
                                                                                            sig):
    drill, mark = a_drill(tmp_path, built())
    p = subprocess.Popen(["bash", str(drill), "aws", "run"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         env={**os.environ, "DRILL_MARK": str(mark), "TMPDIR": str(tmpdir_of_its_own), "DRILL_SLEEP": "30"},
                         start_new_session=True)
    for _ in range(200):
        if mark.exists():
            break
        time.sleep(0.05)
    assert list(tmpdir_of_its_own.iterdir())                    # the kit is running from its folder
    os.killpg(p.pid, getattr(signal, sig))                                       # as a closed tab signals the whole session
    assert p.wait(timeout=30) != 0
    assert "interrupted" in mark.read_text()                    # the kit saw the interrupt and finished first
    assert list(tmpdir_of_its_own.iterdir()) == []


def test_a_release_builds_the_archive_and_signs_the_drills_script_with_the_other_files():
    release = (Path(__file__).resolve().parents[1] / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "python scripts/package_cloudshell.py" in release and "--check" in release
    assert "--require-hashes" in release.split("The CloudShell archive")[1].split("sha256sum")[0]
    assert "drill-*.sh | tee SHA256SUMS" in release and "./kit/dist/drill-*.sh" in release
