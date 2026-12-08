"""#702 (S4 of epic #706): what vcpkg installed for a build decides its ports.

The real build of mosquitto 6e68a2b with vcpkg c424a39, manifest mode, the
CMake build folder with vcpkg_installed/ (fixture SOURCE.md). 0.24.0 listed
all 9 ports of vcpkg.json without a version, the Windows-only dlfcn-win32
"required", and OpenSSL and SQLite3 a second time as pkg:generic from the
CMake cache. Shared with the suite (sbom/vcpkg_build.py, vcpkg_files.py,
suite PR #739).
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX, props, valid_cyclonedx

MQ = FIX / "mosquitto_6e68a2b_vcpkg"
STATUS = "build/vcpkg_installed/vcpkg/status"
PORTS = {"argon2": "20190702", "cjson": "1.7.19", "cunit": "2.1.3", "gtest": "1.18.0",
         "libmicrohttpd": "1.0.5", "openssl": "3.5.10", "pthreads": "3.0.0",
         "sqlite3": "3.54.1"}


def _vcpkg(run: Any) -> dict[str, dict[str, Any]]:
    return {c["name"]: c for c in run.components if c.get("purl", "").startswith("pkg:vcpkg/")}


@pytest.mark.story(702)
def test_each_port_carries_what_vcpkg_installed(bill: Any, tmp_path: Path) -> None:
    tree = tmp_path / "mosquitto"
    shutil.copytree(MQ, tree)
    run = bill(tree)
    assert run.exit_code == 0, run.output
    valid_cyclonedx(run.doc)
    ports = _vcpkg(run)
    assert {n: c.get("version") for n, c in ports.items() if n != "dlfcn-win32"} == PORTS
    openssl = ports["openssl"]
    assert openssl["purl"] == "pkg:vcpkg/openssl@3.5.10"
    assert props(openssl)["jochwacht:evidence:version"] == f"{STATUS}: openssl 3.5.10"
    assert openssl["licenses"] == [{"license": {"id": "Apache-2.0"}}]
    assert props(openssl)["jochwacht:evidence:license"] == (
        "build/vcpkg_installed/x64-linux/share/openssl/vcpkg.spdx.json")
    assert props(ports["pthreads"])["jochwacht:vcpkg-port-version"] == "14"
    # "platform": "windows": vcpkg did not install it on Linux
    win = ports["dlfcn-win32"]
    assert win["scope"] == "excluded" and props(win)["jochwacht:not-in-build"] == STATUS
    assert props(win)["jochwacht:not-shipped-reason"] == (
        "not in the build: vcpkg did not install it for x64-linux")


@pytest.mark.story(702)
def test_a_library_cmake_found_in_the_install_is_one_row(bill: Any, tmp_path: Path) -> None:
    tree = tmp_path / "mosquitto"
    shutil.copytree(MQ, tree)
    run = bill(tree)
    names = [c["name"] for c in run.components]
    assert "OpenSSL" not in names and "SQLite3" not in names        # no pkg:generic twin
    assert names.count("openssl") == names.count("sqlite3") == 1
    ports = _vcpkg(run)
    # where the build uses it decides: CUnit only in test/unit (test material),
    # GTest in the top CMakeLists.txt
    assert ports["cunit"]["scope"] == "excluded"
    assert ports["gtest"]["scope"] == ports["openssl"]["scope"] == "required"


@pytest.mark.story(702)
def test_without_the_install_the_ports_stay_as_declared(bill: Any, tmp_path: Path) -> None:
    """The counter-check: the same tree, vcpkg_installed/ removed: as 0.24.0."""
    tree = tmp_path / "mosquitto"
    shutil.copytree(MQ, tree)
    shutil.rmtree(tree / "build" / "vcpkg_installed")
    run = bill(tree)
    assert run.exit_code == 0, run.output
    ports = _vcpkg(run)
    assert len(ports) == 9 and not any(c.get("version") for c in ports.values())
    assert ports["dlfcn-win32"]["scope"] == "required"
    assert [c.get("version") for c in run.components if c["name"] == "OpenSSL"] == ["3.5.10"]


@pytest.mark.story(702)
def test_a_cache_written_on_windows(bill: Any, tmp_path: Path) -> None:
    """CMake writes C:/... there; the install is placed onto the scanned folder."""
    tree = tmp_path / "mosquitto"
    shutil.copytree(MQ, tree)
    cache = tree / "build" / "CMakeCache.txt"
    text = cache.read_text(encoding="utf-8")
    old = "/tmp/claude-1000/s/087197798971/scratchpad/clones/mosquitto"
    assert old in text
    cache.write_text(text.replace(old, "C:/src/mosquitto"), encoding="utf-8")
    run = bill(tree)
    ports = _vcpkg(run)
    assert ports["argon2"].get("version") == "20190702"
    assert "OpenSSL" not in [c["name"] for c in run.components]


@pytest.mark.story(702)
def test_a_build_folder_outside_named_with_build_dir(bill: Any, tmp_path: Path) -> None:
    src = tmp_path / "src"
    shutil.copytree(MQ, src)
    out = tmp_path / "out"
    shutil.move(src / "build", out)
    run = bill(src, "--build-dir", str(out))
    assert run.exit_code == 0, run.output
    ports = _vcpkg(run)
    assert ports["openssl"].get("version") == "3.5.10"
    assert props(ports["openssl"])["jochwacht:evidence:version"] == (
        "<--build-dir>/vcpkg_installed/vcpkg/status: openssl 3.5.10")
    assert str(tmp_path) not in str(run.doc)          # the path never enters the bill
