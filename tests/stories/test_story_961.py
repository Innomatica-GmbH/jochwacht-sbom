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
    # said apart from development material the project names (cli summary)
    assert "component(s) marked scope=excluded as not in the build" in run.output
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


def test_zephyr_not_from_the_release_tag_is_no_github_release(bill: Any,
                                                             tmp_path: Path) -> None:
    """Built from a commit after the tag: the kernel version and CPE, no
    claim to be the release on GitHub."""
    ws = _workspace(tmp_path)
    for image in ("smp_svr", "mcuboot"):
        version_h = ws / "build" / "smp_svr" / image / "zephyr/include/generated/zephyr/version.h"
        version_h.write_text(version_h.read_text().replace(
            "BUILD_VERSION v4.5.0", "BUILD_VERSION v4.5.0-12-gabc1234"))
    (zephyr,) = _named(bill(ws), "zephyr")
    assert (zephyr["version"], zephyr["purl"], zephyr["cpe"]) == (
        "4.5.0", "pkg:generic/zephyr@4.5.0",
        "cpe:2.3:o:zephyrproject:zephyr:4.5.0:*:*:*:*:*:*:*")


def test_a_module_stating_its_version_is_checkable(bill: Any, tmp_path: Path) -> None:
    """zephyr/module.yml, security: external-references, as west spdx reads
    it: the version, CPE and purl in place of the commit west pinned. The
    mbedTLS sources, also a known copied library (#476), are the one row."""
    run = bill(_workspace(tmp_path))
    (tf,) = _named(run, "tf-psa-crypto")
    assert (tf["version"], tf["purl"], tf["cpe"]) == (
        "1.1.1", "pkg:github/Mbed-TLS/TF-PSA-Crypto@v1.1.1",
        "cpe:2.3:a:trustedfirmware:tf-psa-crypto:1.1.1:*:*:*:*:*:*:*")
    assert props(tf)["jochwacht:evidence:version"] == (
        "modules/crypto/tf-psa-crypto/zephyr/module.yml: security.external-references")
    assert props(tf)["jochwacht:git-commit"] == "765af96a20a2b408474dcd950372ba9af4d26b62"
    (mbedtls,) = [c for c in run.components if c["name"].lower() == "mbedtls"]
    assert (mbedtls["version"], mbedtls["cpe"]) == (
        "4.1.1", "cpe:2.3:a:trustedfirmware:mbed_tls:4.1.1:*:*:*:*:*:*:*")
    # a module stating nothing keeps the commit west pinned
    (zcbor,) = _named(run, "zcbor")
    assert zcbor["version"] == "9164bd18dcd88ff9d9ef98279501fc1093571017"
    assert "cpe" not in zcbor


def test_the_tools_of_the_workspace_are_not_required(bill: Any, tmp_path: Path) -> None:
    run = bill(_workspace(tmp_path))
    tools = [c for c in run.components
             if c["purl"].split("/", 1)[0] in ("pkg:pypi", "pkg:cargo", "pkg:golang", "pkg:npm")]
    assert len(tools) > 200
    assert {c["purl"].split("/", 1)[0] for c in tools} == {
        "pkg:pypi", "pkg:cargo", "pkg:golang", "pkg:npm"}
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


def test_a_build_dir_inside_the_scanned_folder_is_read_once(bill: Any, tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    run = bill(ws, "--build-dir", str(ws / "build" / "smp_svr"))
    assert "(images: smp_svr, mcuboot):" in run.output
    (segger,) = _named(run, "segger")
    assert props(segger)["jochwacht:not-in-build"].count("compile_commands.json") == 2


def test_builds_of_two_workspaces_are_not_guessed_from(bill: Any, tmp_path: Path) -> None:
    """Which workspace fetched what is not one question: the bill is the
    workspaces', and the run says why."""
    _workspace(tmp_path / "mono" / "a")
    _workspace(tmp_path / "mono" / "b")
    run = bill(tmp_path / "mono")
    assert run.exit_code == 0, run.output
    assert "the builds come from several west workspaces" in run.output
    assert not any("compiled nothing of it" in props(c).get("jochwacht:not-shipped-reason", "")
                   for c in run.components)


def test_two_build_folders_are_one_image_set(bill: Any, tmp_path: Path) -> None:
    """The application and the bootloader built apart: what either compiled
    is in the product (mbedtls only the bootloader compiled)."""
    ws = _workspace(tmp_path)
    sysbuild = ws / "build" / "smp_svr"
    shutil.move(sysbuild / "smp_svr", ws / "build" / "app")
    shutil.move(sysbuild / "mcuboot", ws / "build" / "boot")
    shutil.rmtree(sysbuild)
    run = bill(ws)
    assert run.exit_code == 0, run.output
    assert {c["name"] for c in run.components if scope(c) != "excluded"} == BUILT
    assert "(images: app, boot)" in run.output or "(images: boot, app)" in run.output


def test_a_project_beside_the_workspace_keeps_its_packages(bill: Any, tmp_path: Path) -> None:
    """Only the package files of the west workspace are its tools: a backend
    beside the firmware is its own product."""
    _workspace(tmp_path / "mono")
    (tmp_path / "mono" / "backend").mkdir()
    (tmp_path / "mono" / "backend" / "requirements.txt").write_text("requests==2.25.0\n")
    run = bill(tmp_path / "mono")
    assert run.exit_code == 0, run.output
    (requests,) = [c for c in _named(run, "requests") if c.get("version") == "2.25.0"]
    assert scope(requests) != "excluded"
    assert "Zephyr build at ws/build/smp_svr" in run.output


def test_a_submodule_of_the_manifest_repository_is_an_entry(bill: Any, tmp_path: Path) -> None:
    """A fetched submodule of the manifest's own repository (zephyr) stays an
    entry, placed in that repository; the images compiled none of it."""
    ws = _workspace(tmp_path)
    (ws / "zephyr" / ".gitmodules").write_text(
        '[submodule "ext/foo"]\n\tpath = ext/foo\n\turl = https://github.com/example/foo\n')
    (ws / "zephyr" / "ext" / "foo").mkdir(parents=True)
    (ws / "zephyr" / "ext" / "foo" / "foo.c").write_text("int foo;\n")
    run = bill(ws)
    (foo,) = _named(run, "foo")
    assert scope(foo) == "excluded"
    assert props(foo)["jochwacht:not-shipped-reason"] == (
        "not in the build: the Zephyr build compiled nothing of it into the image")


@pytest.mark.parametrize("damage", ["truncated", "image missing"])
def test_a_build_not_stating_what_it_compiled_is_not_guessed_from(
        bill: Any, tmp_path: Path, damage: str) -> None:
    """compile_commands.json cut off, or an image of domains.yaml gone: the
    bill stays the workspace's, and the line says why."""
    ws = _workspace(tmp_path)
    image = ws / "build" / "smp_svr" / "mcuboot"
    if damage == "truncated":
        commands = image / "compile_commands.json"
        commands.write_bytes(commands.read_bytes()[:5000])
    else:
        shutil.rmtree(image)
    run = bill(ws)
    assert run.exit_code == 0, run.output
    assert "Zephyr build at build/smp_svr not read: build/smp_svr/mcuboot" in run.output
    assert scope(_named(run, "hal_stm32")[0]) != "excluded"
    assert not any("compiled nothing of it" in props(c).get("jochwacht:not-shipped-reason", "")
                   for c in run.components)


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
