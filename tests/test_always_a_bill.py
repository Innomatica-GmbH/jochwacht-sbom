"""#537: a run that read build files always writes the bill.

Up to 0.22 every path of "nothing real" ended before the bill was written,
with exit 0: only conditional ones (a PlatformIO project whose every
platform is per board, IRremoteESP8266), CMake options off by default, a
file not understood, build files without a reader beside, a
self-contained library, a Yocto build whose image is unknown. Decided by
the coordination 05.12.2026: never exit 0 without a file; "Found 0
components (+n conditional)"; the CMake text only for CMake options; a
Yocto build with an unknown image writes its bill, incomplete. Only "no
build system found at all" stays exit 2 without a bill.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from click.testing import CliRunner

from jochwacht_sbom.cli import main

CMAKE_OFF = """cmake_minimum_required(VERSION 3.16)
project(app C)
option(WITH_TLS "tls" OFF)
if(WITH_TLS)
  find_package(OpenSSL REQUIRED)
endif()
add_executable(app main.c)
"""

CASES = {
    "cmake-option-off": {"CMakeLists.txt": CMAKE_OFF},
    "platformio-per-board": {"platformio.ini": "[env:a]\nplatform = espressif32\n"
                                               "[env:b]\nplatform = espressif8266\n"},
    "not-understood": {"Cargo.lock": '[[package]\nname = "serde"\n'},
    "unread-beside": {"CMakeLists.txt": "project(x C)\nadd_executable(x x.c)\n",
                      "BUILD.bazel": "cc_binary(name = 'x')\n"},
    "self-contained": {"CMakeLists.txt": "project(x C)\nadd_executable(x x.c)\n"},
}


def _run(proj: Path) -> tuple[int, str, Path]:
    bill = proj.parent / f"{proj.name}.cdx.json"
    res = CliRunner().invoke(main, [str(proj), "--sbom", str(bill), "--no-send"])
    return res.exit_code, " ".join(res.output.split()), bill


@pytest.mark.parametrize("case", sorted(CASES))
def test_read_but_empty_writes_the_bill(tmp_path: Path, case: str) -> None:
    proj = tmp_path / case
    proj.mkdir()
    for name, text in CASES[case].items():
        (proj / name).write_text(text, encoding="utf-8")
    code, out, bill = _run(proj)
    assert code == 0, out
    assert bill.is_file(), out
    doc = json.loads(bill.read_text(encoding="utf-8"))
    conditional = [c for c in doc["components"] if c.get("scope") == "optional"]
    assert "Found 0 components" in out
    if conditional:
        assert f"Found 0 components +{len(conditional)} conditional" in out
    cmake_text = "OpenSSL or LibreSSL" in out
    assert cmake_text == (case == "cmake-option-off"), out


def test_platformio_names_its_ecosystem(tmp_path: Path) -> None:
    proj = tmp_path / "p"
    proj.mkdir()
    (proj / "platformio.ini").write_text(CASES["platformio-per-board"]["platformio.ini"],
                                         encoding="utf-8")
    _, out, _ = _run(proj)
    assert "Found 0 components +2 conditional (platformio) in 1 build files." in out


def _yocto_without_manifest(root: Path) -> None:
    from test_yocto_testdata_unreadable import EXCERPT, IMAGES

    shutil.copytree(EXCERPT, root / "build", symlinks=True)
    for manifest in (root / IMAGES).glob("*.manifest"):
        manifest.unlink()


def test_a_yocto_build_with_unknown_image_writes_the_bill(tmp_path: Path) -> None:
    # coordination 05.12.2026: written, incomplete like any other bill
    root = tmp_path / "project"
    _yocto_without_manifest(root)
    code, out, bill = _run(root)
    assert "A Yocto build was found, but which packages its image installs is unknown" in out
    assert code == 0 and bill.is_file(), out
    assert out.endswith('use the build system\'s SBOM (INHERIT += "create-spdx") or keep the '
                        "image's manifest beside its testdata.json."), out[-300:]
    assert "Bill incomplete: a Yocto build was found" in out


def test_its_layers_recipes_say_the_image_is_not_determined(tmp_path: Path) -> None:
    # the own recipes stay declared (#525), with the reason of the build
    from jochwacht_sbom.sbom.recipes import YOCTO_IMAGE_UNKNOWN_REASON

    root = tmp_path / "project"
    _yocto_without_manifest(root)
    shutil.copytree(Path(__file__).parent / "fixtures" / "meta_raspberrypi_f4276b3",
                    root / "meta-raspberrypi")
    code, out, bill = _run(root)
    assert code == 0, out
    comps = json.loads(bill.read_text(encoding="utf-8"))["components"]
    recipes = [c for c in comps if any(p["name"] == "jochwacht:recipe"
                                       for p in c.get("properties", []))]
    assert len(recipes) == 47 and all(c["scope"] == "optional" for c in recipes)
    reasons = {p["value"] for c in recipes for p in c["properties"]
               if p["name"] == "jochwacht:not-resolved-reason"}
    assert reasons == {YOCTO_IMAGE_UNKNOWN_REASON}


def test_no_build_system_stays_exit_2_without_a_bill(tmp_path: Path) -> None:
    proj = tmp_path / "empty"
    proj.mkdir()
    (proj / "README.md").write_text("nothing\n", encoding="utf-8")
    code, out, bill = _run(proj)
    assert code == 2 and not bill.exists(), out
