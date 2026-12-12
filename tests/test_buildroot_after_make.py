"""Buildroot builds after a plain `make` (#872 Befund 37, F26): how the
collector finds them, what it leaves out and what it says.

The story itself is tests/stories/test_story_872.py; these run on every pull
request, on the same real Buildroot 2026.02.3 tree (fixture
buildroot_qemu_aarch64_2026_02_3).
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest
from click.testing import CliRunner

from jochwacht_sbom.buildroot_build import find_buildroot_builds
from jochwacht_sbom.cli import main
from jochwacht_sbom.sbom.buildroot_show_info import BuildrootShowInfo

FIX = Path(__file__).parent / "fixtures"
ARCHIVE = FIX / "buildroot_qemu_aarch64_2026_02_3" / "buildroot.tar.xz"
YOCTO = FIX / "yocto_kirkstone104_excerpt"

needs_make = pytest.mark.skipif(shutil.which("make") is None, reason="make is not installed")
# A Buildroot build host is Linux; the tree's links and makefiles need it.
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Buildroot builds on Linux")


@pytest.fixture(autouse=True)
def _fresh_results() -> None:
    BuildrootShowInfo.forget()


def _tree(tmp_path: Path) -> Path:
    with tarfile.open(ARCHIVE) as tar:
        tar.extractall(tmp_path / "src", filter="data")
    return tmp_path / "src" / "buildroot"


def _scan(tmp_path: Path, project: Path, *args: str) -> tuple[dict[str, str], str, int]:
    out = tmp_path / "bill.cdx.json"
    res = CliRunner().invoke(main, [str(project), "--sbom", str(out), *args])
    doc = json.loads(out.read_text(encoding="utf-8")) if out.exists() else {}
    shipped = {c["name"]: c.get("version", "") for c in doc.get("components", [])
               if c.get("scope", "required") != "excluded"}
    return shipped, " ".join(res.output.split()), res.exit_code


@needs_make
def test_the_build_inside_the_project_folder_is_found(tmp_path: Path) -> None:
    tree = _tree(tmp_path)
    assert find_buildroot_builds(tree.parent) == [tree]
    shipped, output, code = _scan(tmp_path, tree.parent)
    assert code == 0, output
    assert shipped["linux"] == "6.18.7"


@needs_make
def test_an_o_folder_named_build_is_found(tmp_path: Path) -> None:
    """`make O=build`: the folder name is one the search does not descend
    into, but the folder itself is checked."""
    tree = _tree(tmp_path)
    project = tmp_path / "product"
    out = project / "build"
    out.mkdir(parents=True)
    shutil.copy2(tree / ".config", out / ".config")
    subprocess.run(["make", "-s", "-C", str(tree), f"O={out}", "outputmakefile"],
                   check=True, capture_output=True)
    assert find_buildroot_builds(project) == [out]
    shipped, output, _code = _scan(tmp_path, project)
    assert shipped["busybox"] == "1.37.0", output


def test_no_make_keeps_the_manifest_of_make_legal_info(tmp_path: Path) -> None:
    """Regression guard: a configured build whose list is not read replaces
    nothing; legal-info/manifest.csv is read as before."""
    tree = _tree(tmp_path)
    legal = tree / "output" / "legal-info"
    legal.mkdir(parents=True)
    (legal / "manifest.csv").write_text(
        '"PACKAGE","VERSION","LICENSE","LICENSE FILES","SOURCE ARCHIVE","SOURCE SITE",'
        '"DEPENDENCIES WITH LICENSES"\n'
        '"busybox","1.37.0","GPL-2.0","LICENSE","busybox-1.37.0.tar.bz2",'
        '"https://www.busybox.net/downloads",""\n'
        '"linux","6.18.7","GPL-2.0","COPYING","linux-6.18.7.tar.xz",'
        '"https://cdn.kernel.org/pub/linux/kernel/v6.x",""\n'
        '"glibc","2.42","LGPL-2.1+","COPYING.LIB","glibc-2.42.tar.xz",'
        '"https://ftp.gnu.org/gnu/glibc",""\n', encoding="utf-8")
    shipped, output, code = _scan(tmp_path, tree, "--no-make")
    assert code == 0, output
    assert shipped["busybox"] == "1.37.0" and shipped["linux"] == "6.18.7"
    assert "its package list was not read" not in output
    assert "not found in the package list" not in output
    # the same list without the kernel ends incomplete
    csv = legal / "manifest.csv"
    csv.write_text("".join(x for x in csv.read_text(encoding="utf-8").splitlines(keepends=True)
                           if not x.startswith('"linux"')), encoding="utf-8")
    _shipped, output, _code = _scan(tmp_path, tree, "--no-make")
    assert ("Bill incomplete: Buildroot legal-info/manifest.csv: the Linux kernel not found"
            in output)


def test_make_missing_is_said_with_the_way_by_hand(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tree = _tree(tmp_path)
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    shipped, output, _code = _scan(tmp_path, tree)
    assert "linux" not in shipped
    assert "`make` is not installed" in output
    assert "show-info |" in output and "generate-cyclonedx" in output
    assert "Bill incomplete" in output


def test_the_output_folder_of_an_in_tree_build_points_to_the_tree(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tree = _tree(tmp_path)
    _shipped, output, _code = _scan(tmp_path, tree / "output")
    assert "is the output/ of the Buildroot build in" in output
    assert "run the tool in that folder, the one with .config" in output
    # `cd output && jochwacht-sbom`: "." is that folder
    monkeypatch.chdir(tree / "output")
    _shipped, output, _code = _scan(tmp_path, Path("."))
    assert "is the output/ of the Buildroot build in" in output


def test_a_yocto_image_without_kernel_ends_incomplete(tmp_path: Path) -> None:
    build = tmp_path / "build"
    shutil.copytree(YOCTO, build, symlinks=True)
    _shipped, output, _code = _scan(tmp_path, build)
    assert "not found in the package list" not in output
    for manifest in build.glob("tmp/deploy/images/*/*.manifest"):
        lines = manifest.read_text(encoding="utf-8").splitlines(keepends=True)
        manifest.write_text("".join(x for x in lines if not x.startswith("kernel")),
                            encoding="utf-8")
    _shipped, output, _code = _scan(tmp_path, build)
    assert "Bill incomplete: Yocto build at" in output
    assert "the Linux kernel" in output


def test_no_walk_enters_the_inside_of_the_build(tmp_path: Path) -> None:
    """The inside of a Buildroot build (package sources, host tools, target)
    is pruned for every walk: on a real qemu_aarch64 build ~170 000 folders,
    walked by every finder, 9:35 min with up to 219 s without output; pruned
    10 s (measured 12.12.2026)."""
    from jochwacht_sbom.buildroot_build import build_internals
    from jochwacht_sbom.core import tree as walk

    tree = _tree(tmp_path)
    inside = build_internals(tree.parent)
    assert set(inside) == {tree / "output" / "build", tree / "output" / "target", tree / "dl"}
    everything = {p for p in tree.glob("**/meson.build")}
    assert any("output/build" in p.as_posix() for p in everything)
    try:
        walk.prune(inside)
        assert walk.entries(tree / "output" / "build") == []
        pruned = set(walk.glob(tree, "**/meson.build"))
        assert pruned == {p for p in everything if "output/build" not in p.as_posix()}
    finally:
        walk.reset_pruned()
    # nothing pruned: exactly pathlib's glob
    assert set(walk.glob(tree, "**/meson.build")) == everything
