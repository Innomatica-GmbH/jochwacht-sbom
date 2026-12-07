"""#545 (KDB round), the collector's part: an entry of a Yocto or Buildroot
build carries its release, so the service can file it under the ecosystem
yocto-<release> or buildroot-<release> (docs/kdb-cpe.md, "Einlesen einer
SBOM"). Order of the coordination, 07.12.2026: the release as the purl's
qualifier, as a distribution's; nothing guessed.

Real builds of infra: Yocto scarthgap (poky 5.0.21, yocto_scarthgap4_excerpt)
and Buildroot 2025.08.2 for the ZC706 (buildroot_zc706_2025_08_2): every
pkg:yocto entry carries distro=yocto-5.0, every pkg:buildroot entry
distro=buildroot-2025.08 in the bill (the upload uses the same purl).
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX


def _purls(run: Any, kind: str) -> list[str]:
    return [c["purl"] for c in run.components if c.get("purl", "").startswith(f"pkg:{kind}/")]


@pytest.mark.story(545)
def test_every_yocto_entry_carries_its_release(bill: Any) -> None:
    run = bill(FIX / "yocto_scarthgap4_excerpt", "--release", "1.0")
    assert run.exit_code == 0, run.output
    purls = _purls(run, "yocto")
    assert len(purls) == 35
    assert all(p.endswith("?distro=yocto-5.0") for p in purls), purls
    assert "pkg:yocto/busybox@1.36.1?distro=yocto-5.0" in purls


@pytest.mark.story(545)
def test_every_buildroot_entry_carries_its_release(bill: Any) -> None:
    run = bill(FIX / "buildroot_zc706_2025_08_2", "--release", "1.0")
    assert run.exit_code == 0, run.output
    purls = _purls(run, "buildroot")
    assert len(purls) == 68
    assert all(p.endswith("?distro=buildroot-2025.08") for p in purls), purls
    assert "pkg:buildroot/busybox@1.37.0?distro=buildroot-2025.08" in purls


@pytest.mark.story(545)
def test_legal_info_alone_carries_it_too(bill: Any, tmp_path: Path) -> None:
    # without Buildroot's SBOM: the 24 target packages of manifest.csv
    tree = tmp_path / "zc706"
    shutil.copytree(FIX / "buildroot_zc706_2025_08_2", tree)
    (tree / "output" / "legal-info" / "buildroot.cdx.json").unlink()
    purls = _purls(bill(tree, "--release", "1.0"), "buildroot")
    assert len(purls) == 24
    assert all(p.endswith("?distro=buildroot-2025.08") for p in purls), purls
