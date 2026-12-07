"""KDB round (#545): the release of a Yocto or Buildroot build as the
purl's distro. The fixtures' runs are the story (test_story_545)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from jochwacht_sbom.build_release import BuildRelease

#: the four keys of infra's real builds (testdata.json, measured 07.12.2026)
SCARTHGAP = {"DISTRO": "poky", "DISTRO_CODENAME": "scarthgap", "DISTRO_VERSION": "5.0.21",
             "LAYERSERIES_CORENAMES": "scarthgap"}          # yocto-baum-scarthgap-4
KIRKSTONE = {"DISTRO": "poky", "DISTRO_CODENAME": "kirkstone", "DISTRO_VERSION": "4.0.35",
             "LAYERSERIES_CORENAMES": "kirkstone"}          # yocto-baum-kirkstone-104


@pytest.mark.parametrize(("stated", "release"), [
    ([SCARTHGAP], "yocto-5.0"),
    ([KIRKSTONE], "yocto-4.0"),
    ([SCARTHGAP, SCARTHGAP], "yocto-5.0"),                   # two images of one build
    # a distro of one's own: its DISTRO_VERSION is not Yocto's, oe-core says it
    ([{"DISTRO": "acme", "DISTRO_VERSION": "2.1", "DISTRO_CODENAME": "acme-x",
       "LAYERSERIES_CORENAMES": "scarthgap"}], "yocto-5.0"),
    ([{"DISTRO": "acme", "DISTRO_VERSION": "2.1"}], ""),      # nothing of Yocto's
    ([{"DISTRO_CODENAME": "scarthgap"}], ""),                # the distro's word, not read
    ([{"LAYERSERIES_CORENAMES": "wrynose"}], ""),            # not in the table: no guess
    ([{**SCARTHGAP, "LAYERSERIES_CORENAMES": "kirkstone"}], ""),   # contradicts itself
    ([SCARTHGAP, KIRKSTONE], ""),                            # two releases
    ([{}], ""),
])
def test_the_yocto_release_is_stated_never_guessed(stated: list[dict[str, str]],
                                                   release: str) -> None:
    assert BuildRelease.yocto(stated) == release


@pytest.mark.parametrize(("version", "release"), [
    ("2025.08.2", "buildroot-2025.08"), ("2025.02", "buildroot-2025.02"),
    ("2024.02.10", "buildroot-2024.02"),
    ("2025.11-rc1", ""), ("2025.08-git-00123-gabcdef", ""), ("", ""), ("x", ""),
])
def test_the_buildroot_release(version: str, release: str) -> None:
    assert BuildRelease.buildroot(version) == release


@pytest.mark.parametrize(("purl", "kind", "distro", "upstream", "qualified"), [
    ("pkg:yocto/libz1@1.3.1", "yocto", "yocto-5.0", "zlib",
     "pkg:yocto/libz1@1.3.1?distro=yocto-5.0&upstream=zlib"),
    ("pkg:yocto/libz1@1.3.1", "yocto", "yocto-5.0", "",
     "pkg:yocto/libz1@1.3.1?distro=yocto-5.0"),                     # recipe unknown
    ("pkg:yocto/libz1@1.3.1", "yocto", "", "zlib", "pkg:yocto/libz1@1.3.1?upstream=zlib"),
    ("pkg:buildroot/busybox@1.37.0", "buildroot", "buildroot-2025.08", "busybox",
     "pkg:buildroot/busybox@1.37.0?distro=buildroot-2025.08&upstream=busybox"),
    ("pkg:yocto/zlib@1.3.1", "yocto", "", "", "pkg:yocto/zlib@1.3.1"),
    ("pkg:npm/zlib@1.0.5", "yocto", "yocto-5.0", "zlib", "pkg:npm/zlib@1.0.5"),  # not its type
    ("pkg:yocto/zlib@1.3.1?arch=x86&type=rpm", "yocto", "yocto-5.0", "",
     "pkg:yocto/zlib@1.3.1?arch=x86&distro=yocto-5.0&type=rpm"),     # sorted, as the spec says
    ("pkg:yocto/zlib@1.3.1?distro=yocto-4.0", "yocto", "yocto-5.0", "",
     "pkg:yocto/zlib@1.3.1?distro=yocto-4.0"),                        # a stated one stays
    ("pkg:yocto/gtk%2B3@3.24?x=1#src", "yocto", "yocto-5.0", "gtk+3",
     "pkg:yocto/gtk%2B3@3.24?distro=yocto-5.0&upstream=gtk%2B3&x=1#src"),  # encoded
])
def test_qualify(purl: str, kind: str, distro: str, upstream: str, qualified: str) -> None:
    assert BuildRelease.qualify(purl, kind, distro=distro, upstream=upstream) == qualified


def test_the_buildroot_configuration_head(tmp_path: Path) -> None:
    real = Path(__file__).parent / "fixtures" / "buildroot_zc706_2025_08_2" / ".config"
    assert BuildRelease.buildroot_config(real) == "buildroot-2025.08"
    assert BuildRelease.buildroot_config(tmp_path / "missing") == ""
    other = tmp_path / ".config"
    other.write_text("BR2_HAVE_DOT_CONFIG=y\n", encoding="utf-8")
    assert BuildRelease.buildroot_config(other) == ""


def test_a_yocto_build_without_the_keys_gets_no_distro(tmp_path: Path) -> None:
    from click.testing import CliRunner

    from jochwacht_sbom.cli import main

    build = tmp_path / "build"
    shutil.copytree(Path(__file__).parent / "fixtures" / "yocto_scarthgap4_excerpt", build,
                    symlinks=True)
    for testdata in (build / "tmp" / "deploy" / "images" / "qemux86-64").glob("*.testdata.json"):
        if testdata.is_symlink():
            continue
        data = json.loads(testdata.read_text(encoding="utf-8"))
        for key in ("DISTRO", "DISTRO_CODENAME", "DISTRO_VERSION", "LAYERSERIES_CORENAMES"):
            data.pop(key)
        testdata.write_text(json.dumps(data, indent=1, sort_keys=True), encoding="utf-8")
    out = tmp_path / "bill.json"
    res = CliRunner().invoke(main, [str(build), "--release", "x", "--output", str(out)])
    assert res.exit_code == 0, res.output
    purls = [c["purl"] for c in json.loads(out.read_text(encoding="utf-8"))["components"]
             if c.get("purl", "").startswith("pkg:yocto/")]
    assert purls and not any("distro=" in p for p in purls)
