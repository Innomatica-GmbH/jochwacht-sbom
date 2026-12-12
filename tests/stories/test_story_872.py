"""#872, Befund 37 (F26): a Buildroot build after a plain `make`.

Buildroot writes no SBOM file after `make`. The collector knew a build only by
legal-info/buildroot.cdx.json, found none, read the unpacked package sources
under output/build as projects and gave a list without linux, busybox and
glibc, without a word (Buildroot 2026.02.3, 101 components, 68 without
version, 42 min). Now it runs `make show-info` in the configured build
(--make, default), leaves the build's own folders out of the generic scan and
says loudly when the kernel or the C library is missing.

The real case: a Buildroot 2026.02.3 tree (qemu_aarch64_virt_defconfig),
trimmed to the packages this configuration uses, with the .config and real
files of a real build of it (output/build/packages-file-list.txt, parts of
output/target and of the unpacked sources in output/build); make_fixture.py
beside it says how it was made. The same archive as in the suite.
"""

from __future__ import annotations

import shutil
import tarfile
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX, valid_cyclonedx

from jochwacht_sbom.sbom.buildroot_show_info import BuildrootShowInfo

ARCHIVE = FIX / "buildroot_qemu_aarch64_2026_02_3" / "buildroot.tar.xz"


@pytest.fixture(autouse=True)
def _fresh_results() -> None:
    BuildrootShowInfo.forget()


def _tree(tmp_path: Path) -> Path:
    with tarfile.open(ARCHIVE) as tar:
        tar.extractall(tmp_path / "src", filter="data")
    return tmp_path / "src" / "buildroot"


def _shipped(run: Any) -> dict[str, str]:
    return {c["name"]: c.get("version", "") for c in run.components
            if c.get("scope", "required") != "excluded"}


@pytest.mark.story(872)
def test_after_make_the_bill_holds_linux_busybox_and_glibc(bill: Any, tmp_path: Path) -> None:
    assert shutil.which("make"), "the story needs make, as a Buildroot build host has it"
    run = bill(_tree(tmp_path))
    assert run.exit_code == 0, run.output
    valid_cyclonedx(run.doc)
    shipped = _shipped(run)
    assert shipped["linux"] == "6.18.7"
    assert shipped["busybox"] == "1.37.0"
    assert shipped["glibc"].startswith("2.42")
    assert "Reading the Buildroot build at . (make show-info if needed)" in run.output
    assert "not found in the package list" not in run.output
    # only Buildroot's 56 packages: nothing of output/build read as a project
    assert len(run.components) == 56
    assert all(c.get("purl", "").startswith("pkg:buildroot/") for c in run.components)


@pytest.mark.story(872)
def test_the_old_way_has_no_kernel_and_now_says_so(bill: Any, tmp_path: Path) -> None:
    """Counter-check: without show-info there is no kernel, busybox or glibc,
    and the run ends with "Bill incomplete" instead of a list that looks valid."""
    run = bill(_tree(tmp_path), "--no-make")
    assert not {"linux", "busybox", "glibc"} & set(_shipped(run))
    assert "`make show-info` not run" in run.output
    assert "Bill incomplete: Buildroot build at .: its package list was not read" in run.output
