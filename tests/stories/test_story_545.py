"""#545 (KDB round), the collector's part: an entry of a Yocto or Buildroot
build carries its release, so the service can file it under the ecosystem
yocto-<release> or buildroot-<release>, and its purl names the recipe it is
built from (docs/kdb-cpe.md of jochwacht-cloud, "Einlesen einer SBOM";
vertrag-abgleich-neu.md §5). Orders of the coordination, 07.12.2026: the
release as the purl's distro, as a distribution's; the entry is the package
(libz1), the purl names the recipe: pkg:yocto/zlib@1.3.1?distro=yocto-5.0.
Without pkgdata no purl, counted with its reason; nothing guessed.

Real builds of infra: Yocto scarthgap (poky 5.0.21, yocto_scarthgap4_excerpt,
whose pkgdata names the recipe of 5 of the image's 35 packages) and
Buildroot 2025.08.2 for the ZC706 (buildroot_zc706_2025_08_2).
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX


def _named(run: Any) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for c in run.components:
        if c.get("type") != "file":
            out.setdefault(c["name"], []).append(c.get("purl", ""))
    return out


@pytest.mark.story(545)
def test_a_yocto_package_names_its_recipe_and_release(bill: Any) -> None:
    run = bill(FIX / "yocto_scarthgap4_excerpt", "--release", "1.0")
    assert run.exit_code == 0, run.output
    named = _named(run)
    assert named["libz1"] == ["pkg:yocto/zlib@1.3.1?distro=yocto-5.0"]
    assert named["libc6"] == ["pkg:yocto/glibc@2.39+git?distro=yocto-5.0"]
    with_purl = sorted(p for purls in named.values() for p in purls if p)
    assert with_purl == [
        "pkg:yocto/base-files@3.0.14?distro=yocto-5.0",
        "pkg:yocto/glibc@2.39+git?distro=yocto-5.0",
        "pkg:yocto/netbase@6.4?distro=yocto-5.0",
        "pkg:yocto/sysvinit-inittab@2.88dsf?distro=yocto-5.0",
        "pkg:yocto/zlib@1.3.1?distro=yocto-5.0",
    ]
    # the 30 packages whose recipe the excerpt's pkgdata does not name: no
    # purl (no pkg:yocto/<package>, no pkg:generic), counted with the reason
    assert named["busybox"] == [""] and named["busybox-syslog"] == [""]
    assert sum(1 for purls in named.values() if purls == [""]) == 30
    assert "30 of 35 packages carry no purl: pkgdata names no recipe for it" in run.output


@pytest.mark.story(545)
def test_a_yocto_manifest_without_its_build_names_no_purl(bill: Any, tmp_path: Path) -> None:
    folder = tmp_path / "images"
    shutil.copytree(FIX / "yocto_scarthgap4_excerpt" / "tmp" / "deploy" / "images", folder,
                    symlinks=True)
    run = bill(folder, "--release", "1.0")
    assert run.exit_code == 0, run.output
    named = _named(run)
    assert "libz1" in named and len(named) >= 35
    assert all(p == "" for purls in named.values() for p in purls), named
    assert "carry no purl: pkgdata names no recipe for it" in run.output


@pytest.mark.story(545)
def test_a_buildroot_package_names_itself_and_its_release(bill: Any) -> None:
    run = bill(FIX / "buildroot_zc706_2025_08_2", "--release", "1.0")
    assert run.exit_code == 0, run.output
    purls = [c for c in run.components if c.get("purl", "").startswith("pkg:buildroot/")]
    assert len(purls) == 68
    for c in purls:
        assert c["purl"].split("/", 1)[1].split("?")[0].split("@")[0] == c["name"], c
        assert c["purl"].endswith("?distro=buildroot-2025.08"), c
    # host-acl in Buildroot's SBOM (bom-ref) is acl's build for the host
    host_acl = [c for c in purls if c["name"] == "acl"]
    assert [(c["purl"], c.get("scope")) for c in host_acl] == [
        ("pkg:buildroot/acl@2.3.2?distro=buildroot-2025.08", "excluded")]


@pytest.mark.story(545)
def test_legal_info_alone_carries_it_too(bill: Any, tmp_path: Path) -> None:
    # without Buildroot's SBOM: the 24 target packages of manifest.csv
    tree = tmp_path / "zc706"
    shutil.copytree(FIX / "buildroot_zc706_2025_08_2", tree)
    (tree / "output" / "legal-info" / "buildroot.cdx.json").unlink()
    run = bill(tree, "--release", "1.0")
    purls = [c["purl"] for c in run.components if c.get("purl", "").startswith("pkg:buildroot/")]
    assert len(purls) == 24
    assert all(p.endswith("?distro=buildroot-2025.08") for p in purls), purls
