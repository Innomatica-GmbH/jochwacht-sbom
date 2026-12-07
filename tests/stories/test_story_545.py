"""#545 (KDB round), the collector's part: an entry of a Yocto or Buildroot
build carries its release, so the service can file it under the ecosystem
yocto-<release> or buildroot-<release> (docs/kdb-cpe.md, "Einlesen einer
SBOM"). Order of the coordination, 07.12.2026: the release as the purl's
qualifier, as a distribution's; nothing guessed.

Real builds of infra: Yocto scarthgap (poky 5.0.21, yocto_scarthgap4_excerpt)
and Buildroot 2025.08.2 for the ZC706 (buildroot_zc706_2025_08_2): every
pkg:yocto entry carries distro=yocto-5.0, every pkg:buildroot entry
distro=buildroot-2025.08 in the bill (the upload uses the same purl).
Supplement of the same day (model "gebaut aus"): upstream=<recipe>, Yocto's
PN as pkgdata names it (the excerpt holds pkgdata of 4 of the image's
packages: libc6 is built from glibc), a Buildroot package its own name;
without a known recipe no upstream.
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
    assert all("distro=yocto-5.0" in p for p in purls), purls
    assert "pkg:yocto/busybox@1.36.1?distro=yocto-5.0" in purls       # no pkgdata of it
    assert sorted(p for p in purls if "upstream=" in p) == [
        "pkg:yocto/base-files@3.0.14?distro=yocto-5.0&upstream=base-files",
        "pkg:yocto/libc6@2.39+git0+be1e627cd7?distro=yocto-5.0&upstream=glibc",
        "pkg:yocto/netbase@6.4?distro=yocto-5.0&upstream=netbase",
        "pkg:yocto/sysvinit-inittab@2.88dsf?distro=yocto-5.0&upstream=sysvinit-inittab",
    ]


@pytest.mark.story(545)
def test_every_buildroot_entry_carries_its_release(bill: Any) -> None:
    run = bill(FIX / "buildroot_zc706_2025_08_2", "--release", "1.0")
    assert run.exit_code == 0, run.output
    purls = _purls(run, "buildroot")
    assert len(purls) == 68
    for p in purls:
        # a host- package is the host build of the same package (acl.mk)
        name = p.split("/", 1)[1].split("?", 1)[0].split("@", 1)[0].removeprefix("host-")
        assert p.endswith(f"?distro=buildroot-2025.08&upstream={name}"), p
    assert "pkg:buildroot/host-acl@2.3.2?distro=buildroot-2025.08&upstream=acl" in purls
    assert "pkg:buildroot/busybox@1.37.0?distro=buildroot-2025.08&upstream=busybox" in purls


@pytest.mark.story(545)
def test_legal_info_alone_carries_it_too(bill: Any, tmp_path: Path) -> None:
    # without Buildroot's SBOM: the 24 target packages of manifest.csv
    tree = tmp_path / "zc706"
    shutil.copytree(FIX / "buildroot_zc706_2025_08_2", tree)
    (tree / "output" / "legal-info" / "buildroot.cdx.json").unlink()
    purls = _purls(bill(tree, "--release", "1.0"), "buildroot")
    assert len(purls) == 24
    assert all("?distro=buildroot-2025.08&upstream=" in p for p in purls), purls
