"""story(961): a Zephyr build lists what west build compiled into the image.

Measured 14.12.2026 with 0.25.2 on Zephyr 4.5.0, smp_svr with Bluetooth and
mcuboot (sysbuild) for nrf52840dk, 12 west projects fetched: 638 entries, all
83 projects of west.yml and the package files of the tools in the workspace
required, 130 findings on the service and none of them in the image, Zephyr
itself only as pkg:generic/Zephyr without a version, Go's stdlib with the Go
of the scanning machine. The fixture holds the real build files of that
build and workspace (make_fixture.py), recorded at another path than the one
the test reads them from, as in a CI.
"""

from __future__ import annotations

import shutil
import tarfile
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX, props, scope, valid_cyclonedx

ARCHIVE = FIX / "zephyr_smp_svr_4_5_0" / "workspace.tar.xz"
#: what the two images compiled (compile_commands.json): sources or includes
BUILT = {"zephyr", "cmsis_6", "hal_nordic", "littlefs", "mbedtls", "mcuboot", "tf-psa-crypto",
         "zcbor"}
#: fetched by west and not built into either image
FETCHED_NOT_BUILT = {"cmsis", "picolibc", "segger", "tf-psa-crypto-drivers"}

pytestmark = pytest.mark.story(961)


def _workspace(tmp_path: Path) -> Path:
    with tarfile.open(ARCHIVE) as tar:
        tar.extractall(tmp_path, filter="data")
    return tmp_path / "ws"


def _named(run: Any, name: str) -> list[dict[str, Any]]:
    return [c for c in run.components if c["name"] == name]


def test_only_what_the_image_compiled_is_required(bill: Any, tmp_path: Path) -> None:
    run = bill(_workspace(tmp_path))
    assert run.exit_code == 0, run.output
    required = {c["name"] for c in run.components if scope(c) != "excluded"}
    assert required == BUILT
    # not fetched: no entry at all (hal_stm32, openthread, the Cypress submodules)
    for name in ("hal_stm32", "hal_nxp", "openthread", "trusted-firmware-m", "mtb-pdl-cat1"):
        assert not _named(run, name), name
    for name in FETCHED_NOT_BUILT:
        (comp,) = _named(run, name)
        assert scope(comp) == "excluded"
        assert props(comp)["jochwacht:not-shipped-reason"] == (
            "not in the build: the Zephyr build compiled nothing of it into the image")
        assert props(comp)["jochwacht:not-in-build"] == (
            "build/smp_svr/smp_svr/compile_commands.json, "
            "build/smp_svr/mcuboot/compile_commands.json")
    assert "Zephyr build at build/smp_svr (images: smp_svr, mcuboot)" in run.output
    valid_cyclonedx(run.doc)


def test_zephyr_itself_is_required_with_version_and_cpe(bill: Any, tmp_path: Path) -> None:
    run = bill(_workspace(tmp_path))
    (zephyr,) = _named(run, "zephyr")
    assert (zephyr["version"], zephyr["purl"], zephyr["cpe"]) == (
        "4.5.0", "pkg:github/zephyrproject-rtos/zephyr@v4.5.0",
        "cpe:2.3:o:zephyrproject:zephyr:4.5.0:*:*:*:*:*:*:*")
    assert scope(zephyr) != "excluded"
    assert props(zephyr)["jochwacht:evidence:version"] == (
        "build/smp_svr/smp_svr/zephyr/include/generated/zephyr/version.h: "
        "KERNEL_VERSION_STRING")
    assert not _named(run, "Zephyr")          # find_package(Zephyr) is this entry


def test_the_tools_of_the_workspace_are_not_required(bill: Any, tmp_path: Path) -> None:
    run = bill(_workspace(tmp_path))
    tools = [c for c in run.components
             if c["purl"].split("/", 1)[0] in ("pkg:pypi", "pkg:cargo", "pkg:golang", "pkg:npm")]
    assert len(tools) > 200
    assert all(scope(c) == "excluded" for c in tools)
    (stdlib,) = _named(run, "stdlib")
    # mcuboot's go.mod says "go 1.14": no version, never the Go of this machine
    assert "version" not in stdlib and stdlib["purl"] == "pkg:golang/stdlib"
    assert "jochwacht:go-version-source" not in props(stdlib)


def test_a_build_folder_outside_the_workspace(bill: Any, tmp_path: Path) -> None:
    ws = _workspace(tmp_path / "a")
    build = tmp_path / "out"
    shutil.move(ws / "build" / "smp_svr", build)
    run = bill(ws, "--build-dir", str(build))
    assert run.exit_code == 0, run.output
    assert {c["name"] for c in run.components if scope(c) != "excluded"} == BUILT


def test_without_a_build_the_output_says_the_workspace_was_read(bill: Any,
                                                                 tmp_path: Path) -> None:
    """Nothing is guessed: no build folder, the bill of today, and the line."""
    ws = _workspace(tmp_path)
    shutil.rmtree(ws / "build")
    run = bill(ws)
    assert run.exit_code == 0, run.output
    assert "west workspace without a Zephyr build folder: the bill lists the workspace" \
        in run.output
    assert scope(_named(run, "hal_stm32")[0]) != "excluded"
    assert not _named(run, "zephyr")
