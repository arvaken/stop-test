"""The kit as one archive for AWS CloudShell, and the script the app's one line runs (Arvaken's back-end brief, P4).

    python scripts/package_cloudshell.py 0.11.2 --wheel dist/arvaken_stop_test-0.11.2-py3-none-any.whl \
        --deps deps.txt --wheels wheels/ --python cpython.tar.gz --out dist/

**What it is.** One gzipped tar, `stop-test-<version>-cloudshell-x86_64-linux.tar.gz`, that the line's script unpacks
into a folder from `mktemp -d`, runs, and removes on every exit. Under `arvaken-drill/`:

- `python/`: a standalone CPython 3.12 for x86_64 Linux (python-build-standalone, `install_only_stripped`), packed only
  if it hashes to `PYTHON_SHA256`, the same CPython Arvaken's first look runs on. CloudShell's own Python is too old.
- `site/`: the kit's own wheel and every package `uv.lock` pins for it and its AWS module, each wheel unpacked only if it
  hashes to one of the SHA-256s the exported requirements name for it (`uv export`, as the requirements file is made).

**The same bytes from the same inputs.** Entries are in the order of their names, with mtime 0, owner 0 and a fixed
mode, and the gzip layer is written with mtime 0. `--check` builds twice and compares.

**The script** (`drill-<version>.sh`, from `cloudshell/drill.sh.in`) carries the archive's address on this release and
its SHA-256. The release workflow lists both files in SHA256SUMS and signs each with Sigstore, so the SHA-256 of the
script that the app's line pins names one exact release.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import re
import stat
import sys
import tarfile
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
TEMPLATE = REPO / "cloudshell" / "drill.sh.in"
RELEASES = "https://github.com/arvaken/stop-test/releases/download"
PREFIX = "arvaken-drill/"
# The first look's CPython (arvaken/arvaken, packages/product/scripts/package_look.py): moved only with a kit release.
PYTHON_URL = ("https://github.com/astral-sh/python-build-standalone/releases/download/20260718/"
              "cpython-3.12.13%2B20260718-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz")
PYTHON_SHA256 = "5854aa6ec71cad00334d5065633c210b2e7feb40956767a59a91791cadcf0b79"
FILE_MODE, EXEC_MODE, DIR_MODE = 0o644, 0o755, 0o755
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")


class Refused(Exception):
    """The archive cannot be built as asked; the message says why."""


def archive_name(version: str) -> str:
    return f"stop-test-{version}-cloudshell-x86_64-linux.tar.gz"


def script_name(version: str) -> str:
    return f"drill-{version}.sh"


def _member(name: str, *, kind: bytes = tarfile.REGTYPE, size: int = 0, mode: int = FILE_MODE,
            linkname: str = "") -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type, info.size, info.mode, info.mtime, info.linkname = kind, size, mode, 0, linkname
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    return info


def python_entries(data: bytes, pinned: str = PYTHON_SHA256) -> list[tuple[tarfile.TarInfo, bytes | None]]:
    """The standalone CPython's files under `python/`, refused unless its archive hashes to the pin."""
    if hashlib.sha256(data).hexdigest() != pinned:
        raise Refused("the CPython archive does not hash to PYTHON_SHA256")
    out: list[tuple[tarfile.TarInfo, bytes | None]] = []
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for m in tar.getmembers():
            name = m.name.lstrip("./")
            if not (name == "python" or name.startswith("python/")) or ".." in Path(name).parts:
                raise Refused(f"the CPython archive holds {m.name!r}, outside python/")
            mode = EXEC_MODE if (m.isdir() or m.mode & stat.S_IXUSR) else FILE_MODE
            if m.isdir():
                out.append((_member(PREFIX + name, kind=tarfile.DIRTYPE, mode=DIR_MODE), None))
            elif m.issym():
                out.append((_member(PREFIX + name, kind=tarfile.SYMTYPE, mode=0o777, linkname=m.linkname), None))
            elif m.isfile():
                body = tar.extractfile(m).read()
                out.append((_member(PREFIX + name, size=len(body), mode=mode), body))
            else:
                raise Refused(f"the CPython archive holds {m.name!r}, neither a file, a folder nor a link")
    return out


def pinned_hashes(exported: str) -> dict[str, set[str]]:
    """Each package the exported requirements name (normalised), with the SHA-256s they allow for it."""
    out: dict[str, set[str]] = {}
    current = None
    for line in exported.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not line[0].isspace():
            current = re.split(r"[=<>!~;\[ @]", stripped, maxsplit=1)[0].lower().replace("_", "-").replace(".", "-")
            out.setdefault(current, set())
        out.setdefault(current or "", set()).update(re.findall(r"--hash=sha256:([0-9a-f]{64})", stripped))
    return out


def _project(wheel: str) -> str:
    return wheel.split("-", 1)[0].lower().replace("_", "-").replace(".", "-")


def wheel_entries(wheels: dict[str, bytes], exported: str, kit: tuple[str, bytes]) -> list[tuple[tarfile.TarInfo, bytes]]:
    """Every wheel unpacked under `site/`: the kit's own, and each the requirements pin, held to their hashes."""
    pins = pinned_hashes(exported)
    seen = set()
    for name, data in wheels.items():
        project = _project(name)
        if project not in pins:
            raise Refused(f"{name} is not a package the kit's requirements name")
        if hashlib.sha256(data).hexdigest() not in pins[project]:
            raise Refused(f"{name} does not hash to a SHA-256 the requirements name for {project}")
        seen.add(project)
    missing = sorted(set(pins) - seen)
    if missing:
        raise Refused(f"no wheel for {', '.join(missing)}")
    out: list[tuple[tarfile.TarInfo, bytes]] = []
    for name, data in sorted([kit, *wheels.items()]):
        with zipfile.ZipFile(io.BytesIO(data)) as wheel:
            for entry in wheel.namelist():
                if entry.endswith("/"):
                    continue
                if entry.startswith("/") or ".." in Path(entry).parts:
                    raise Refused(f"{name} holds {entry!r}, outside its own folder")
                body = wheel.read(entry)
                mode = EXEC_MODE if entry.endswith(".so") or ".so." in entry else FILE_MODE
                out.append((_member(f"{PREFIX}site/{entry}", size=len(body), mode=mode), body))
    return out


def build(python: bytes, wheels: dict[str, bytes], exported: str, kit: tuple[str, bytes], *,
          pinned: str = PYTHON_SHA256) -> bytes:
    entries = python_entries(python, pinned) + wheel_entries(wheels, exported, kit)
    names = [e.name for e, _ in entries]
    if len(names) != len(set(names)):
        dup = sorted({n for n in names if names.count(n) > 1})
        raise Refused(f"two files would be written to one place: {dup[:3]}")
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for info, body in sorted(entries, key=lambda e: e[0].name):
            tar.addfile(info, io.BytesIO(body) if body is not None else None)
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=0, compresslevel=9) as gz:
        gz.write(raw.getvalue())
    return out.getvalue()


def script(version: str, archive_sha256: str, base: str = RELEASES) -> str:
    if not VERSION.fullmatch(version) or not re.fullmatch(r"[0-9a-f]{64}", archive_sha256):
        raise Refused("a version is N.N.N and a SHA-256 is 64 hexadecimal characters")
    text = TEMPLATE.read_text(encoding="utf-8")
    return (text.replace("@VERSION@", version)
            .replace("@ARCHIVE_URL@", f"{base}/v{version}/{archive_name(version)}")
            .replace("@ARCHIVE_SHA256@", archive_sha256))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    p.add_argument("version")
    p.add_argument("--wheel", type=Path, required=True, help="the kit's own wheel")
    p.add_argument("--deps", type=Path, required=True, help="uv export's requirements, with hashes")
    p.add_argument("--wheels", type=Path, required=True, help="a folder holding one wheel for each package they pin")
    p.add_argument("--python", type=Path, required=True, help="the pinned CPython archive")
    p.add_argument("--out", type=Path)
    p.add_argument("--check", action="store_true", help="build twice and compare")
    args = p.parse_args(argv)
    if not VERSION.fullmatch(args.version) or not args.wheel.name.startswith(f"arvaken_stop_test-{args.version}-"):
        raise SystemExit(f"{args.wheel.name} is not version {args.version}'s wheel")
    inputs = (args.python.read_bytes(), {w.name: w.read_bytes() for w in sorted(args.wheels.glob("*.whl"))},
              args.deps.read_text(encoding="utf-8"), (args.wheel.name, args.wheel.read_bytes()))
    try:
        archive = build(*inputs)
        if args.check and build(*inputs) != archive:
            raise Refused("two builds from the same inputs differ")
    except Refused as e:
        print(f"refused: {e}", file=sys.stderr)
        return 1
    digest = hashlib.sha256(archive).hexdigest()
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / archive_name(args.version)).write_bytes(archive)
        (args.out / script_name(args.version)).write_text(script(args.version, digest), encoding="utf-8")
    print(f"{digest}  {archive_name(args.version)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
