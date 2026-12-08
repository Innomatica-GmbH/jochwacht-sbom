"""#731 (S8 of epic #706): the release of a Yocto or Buildroot build as the
distro of its purls, the form of the cloud's ecosystems (yocto-<release>,
buildroot-<release>): pkg:yocto/zlib@1.3.1?distro=yocto-5.0. Shared with the
suite (sbom/build_release.py, suite PR #734). Before, no purl named the
release, so the KDB's assignments per release did not apply.

Real builds of infra: Yocto scarthgap (poky 5.0.21) and kirkstone (poky
4.0.35), each with the four keys of its image's testdata.json taken from the
archive, and Buildroot 2025.08.2 for the ZC706. Nothing is guessed: a build
that states no release gets no distro, and the run says so.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX, valid_cyclonedx

IMAGES = Path("tmp") / "deploy" / "images" / "qemux86-64"
SCARTHGAP_DATA = IMAGES / "core-image-minimal-qemux86-64.rootfs-20261113162618.testdata.json"
RELEASE_KEYS = ("DISTRO", "DISTRO_CODENAME", "DISTRO_VERSION", "LAYERSERIES_CORENAMES")


def _purls(run: Any, kind: str) -> list[str]:
    return [c["purl"] for c in run.components if c.get("purl", "").startswith(f"pkg:{kind}/")]


@pytest.mark.story(731)
@pytest.mark.parametrize(("excerpt", "release", "count"), [
    ("yocto_scarthgap4_excerpt", "yocto-5.0", 4),
    ("yocto_kirkstone104_excerpt", "yocto-4.0", 30),
])
def test_a_yocto_build_names_its_release(bill: Any, tmp_path: Path, excerpt: str,
                                         release: str, count: int) -> None:
    build = tmp_path / "build"
    shutil.copytree(FIX / excerpt, build, symlinks=True)
    run = bill(build / "tmp")
    assert run.exit_code == 0, run.output
    purls = _purls(run, "yocto")
    assert len(purls) == count
    assert all(p.endswith(f"?distro={release}") for p in purls), purls
    assert "Yocto release" not in run.output
    valid_cyclonedx(run.doc)


@pytest.mark.story(731)
def test_a_yocto_build_that_states_no_release_gets_none(bill: Any, tmp_path: Path) -> None:
    """The counter-check: the same build, its testdata.json without the four keys."""
    build = tmp_path / "build"
    shutil.copytree(FIX / "yocto_scarthgap4_excerpt", build, symlinks=True)
    data = json.loads((build / SCARTHGAP_DATA).read_text(encoding="utf-8"))
    for key in RELEASE_KEYS:
        del data[key]
    (build / SCARTHGAP_DATA).write_text(json.dumps(data, indent=1, sort_keys=True),
                                        encoding="utf-8")
    run = bill(build / "tmp")
    assert run.exit_code == 0, run.output
    purls = _purls(run, "yocto")
    assert len(purls) == 4 and not any("distro=" in p for p in purls), purls
    assert "Yocto release not stated by the build" in " ".join(run.output.split())


@pytest.mark.story(731)
def test_a_buildroot_build_names_its_release(bill: Any, tmp_path: Path) -> None:
    run = bill(FIX / "buildroot_zc706_2025_08_2")
    assert run.exit_code == 0, run.output
    purls = _purls(run, "buildroot")
    assert len(purls) == 68      # Buildroot's own SBOM, its host tools among them
    assert all(p.endswith("?distro=buildroot-2025.08") for p in purls), purls
    valid_cyclonedx(run.doc)
    # legal-info alone: the 24 target packages of manifest.csv
    tree = tmp_path / "zc706"
    shutil.copytree(FIX / "buildroot_zc706_2025_08_2", tree)
    (tree / "output" / "legal-info" / "buildroot.cdx.json").unlink()
    run = bill(tree)
    purls = _purls(run, "buildroot")
    assert len(purls) == 24
    assert all(p.endswith("?distro=buildroot-2025.08") for p in purls), purls


@pytest.mark.story(731)
def test_a_development_version_of_buildroot_is_no_release(bill: Any, tmp_path: Path) -> None:
    """The real configurations with their head written by a development version."""
    tree = tmp_path / "zc706"
    shutil.copytree(FIX / "buildroot_zc706_2025_08_2", tree)
    for config in (tree / ".config", tree / "output" / "legal-info" / "buildroot.config"):
        text = config.read_text(encoding="utf-8")
        assert "# Buildroot 2025.08.2 Configuration" in text
        config.write_text(text.replace("Buildroot 2025.08.2 ", "Buildroot 2025.11-rc1 "),
                          encoding="utf-8")
    run = bill(tree)
    assert run.exit_code == 0, run.output
    purls = _purls(run, "buildroot")
    assert len(purls) == 68 and not any("distro=" in p for p in purls), purls
    assert "Buildroot release not stated by the build" in " ".join(run.output.split())
