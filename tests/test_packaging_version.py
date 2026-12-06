"""The package's version is said in three places, and a release is refused unless they agree: the release workflow
checks the tag against pyproject.toml and the probe's, and this checks the kit's own `__version__` (which a result
records) against both, so a version that moved in one place alone fails here and not at the release."""
import tomllib
from pathlib import Path

import arvaken_stop_test

ROOT = Path(__file__).resolve().parents[1]


def test_the_kits_version_is_the_packages_and_the_probes():
    package = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    probe = tomllib.loads((ROOT / "probe" / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    assert arvaken_stop_test.__version__ == package == probe
