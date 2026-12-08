"""#403: the purl of a Yocto package names the recipe it was built from.

The suite has written the recipe purl since its PR #569 (read from pkgdata:
libz1 is built from pkg:yocto/zlib). The module never reached the collector,
which was not on the SHARED list of ci/sync-twin.py. Measured 08.12.2026:
jochwacht-sbom 0.23.0 wrote pkg:yocto/libz1@1.2.11 and
pkg:yocto/busybox-hwclock@1.35.0 for the build behind test SBOM 15
(kirkstone-104).

The real excerpt of that build: tests/fixtures/yocto_kirkstone104_excerpt.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX, valid_cyclonedx


def _purls(b: Any) -> dict[str, str]:
    return {c["name"]: c.get("purl", "") for c in b.components}


@pytest.mark.story(403)
def test_kirkstone_packages_carry_the_purl_of_their_recipe(tmp_path: Path, bill: Any) -> None:
    build = tmp_path / "build"
    shutil.copytree(FIX / "yocto_kirkstone104_excerpt", build, symlinks=True)
    b = bill(build / "tmp")
    assert b.exit_code == 0, b.output
    purls = _purls(b)
    # #731: with the release the build states (poky 4.0.35, kirkstone)
    assert purls["libz1"] == "pkg:yocto/zlib@1.2.11?distro=yocto-4.0"
    assert purls["busybox-hwclock"] == purls["busybox"] == (
        "pkg:yocto/busybox@1.35.0?distro=yocto-4.0")
    assert purls["libc6"] == "pkg:yocto/glibc@2.35?distro=yocto-4.0"
    assert len(purls) == 30 and all(purls.values())   # every package has its recipe
    valid_cyclonedx(b.doc)


@pytest.mark.story(403)
def test_without_pkgdata_no_purl_is_guessed(tmp_path: Path, bill: Any) -> None:
    """The counter-check: the same image without pkgdata. No recipe purl from
    the package name (the bill's generic fallback, as the suite writes it,
    claims no recipe); the run counts the packages with the reason."""
    build = tmp_path / "build"
    shutil.copytree(FIX / "yocto_kirkstone104_excerpt", build, symlinks=True)
    shutil.rmtree(build / "tmp" / "pkgdata")
    b = bill(build / "tmp")
    assert b.exit_code == 0, b.output
    purls = _purls(b)
    assert not any(p.startswith("pkg:yocto/") for p in purls.values()), purls
    assert purls["libz1"] == "pkg:generic/libz1@1.2.11"
    assert "Yocto entries without purl (built from unknown): 30" in b.output
    assert "no pkgdata in the build directory: 30" in b.output
