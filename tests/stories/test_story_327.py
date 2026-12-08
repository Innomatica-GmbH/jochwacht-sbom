"""#327: the collector reads only the folder it is given.

Found by kunde4 (jw-pi3, 03.12.2026): an unpacked Debian bookworm-slim rootfs
ended with "internal error (PermissionError)", the CMake pass followed
var/run -> /run out of the tree; a project with a link to a foreign folder
holding a CMakeCache.txt got OpenSSL 1.0.1 "required" from it. The criteria
of the ticket, one test each; the last one measures every file and folder
the run opens (Python's audit events), not only the bill.
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX

CMAKELISTS = ("cmake_minimum_required(VERSION 3.16)\nproject(app C)\n"
              "option(WITH_TLS \"TLS\" OFF)\nif(WITH_TLS)\n  find_package(OpenSSL REQUIRED)\n"
              "endif()\nadd_executable(app main.c)\n")
#: a foreign build's cache: TLS on, OpenSSL 1.0.1 of another machine
FOREIGN_CACHE = ("# This is the CMakeCache file.\nWITH_TLS:BOOL=ON\n"
                 "OPENSSL_VERSION:STRING=1.0.1\n"
                 "OPENSSL_INCLUDE_DIR:PATH=/opt/old/include\n"
                 "CMAKE_HOME_DIRECTORY:INTERNAL=/elsewhere/app\n")


def _rows(run: Any) -> list[tuple[str, str | None, str | None]]:
    return [(c["name"], c.get("version"), c.get("scope")) for c in run.components]


def _project(root: Path) -> Path:
    root.mkdir(parents=True)
    (root / "CMakeLists.txt").write_text(CMAKELISTS, encoding="utf-8")
    (root / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    return root


def _foreign(where: Path) -> Path:
    (where / "build").mkdir(parents=True)
    (where / "build" / "CMakeCache.txt").write_text(FOREIGN_CACHE, encoding="utf-8")
    return where


@pytest.mark.story(327)
def test_a_link_to_a_foreign_folder_leaves_the_bill_as_without_it(
        bill: Any, tmp_path: Path) -> None:
    plain = bill(_project(tmp_path / "plain"))
    root = _project(tmp_path / "app")
    (root / "build").symlink_to(_foreign(tmp_path / "foreign") / "build",
                                target_is_directory=True)
    linked = bill(root)
    assert linked.exit_code == plain.exit_code == 0, linked.output
    # the same bill: OpenSSL only as the project's own option (WITH_TLS OFF),
    # optional and without a version; nothing of the foreign cache
    assert _rows(linked) == _rows(plain) == [("OpenSSL", None, "optional")]
    assert "1.0.1" not in linked.output and "required" not in linked.output
    assert "No components in the DEFAULT build" in linked.output
    assert "Not followed, a link out of the scanned folder: build" in linked.output


@pytest.mark.story(327)
def test_a_debian_rootfs_with_var_run_to_run_reads_without_a_crash(
        bill: Any, tmp_path: Path) -> None:
    rootfs = tmp_path / "rootfs"
    shutil.copytree(FIX / "debian_bookworm_slim", rootfs)
    (rootfs / "var" / "run").symlink_to("/run", target_is_directory=True)   # as in the image
    (rootfs / "etc" / "os-release").symlink_to("../usr/lib/os-release")
    run = bill(rootfs)
    assert run.exit_code == 0, run.output
    assert "internal error" not in run.output and "PermissionError" not in run.output
    assert len(run.components) == 88                  # var/lib/dpkg/status
    assert not [p for p in rootfs.rglob("*diagnos*")], "a diagnosis file in the scanned folder"


@pytest.mark.story(327)
def test_a_link_inside_the_project_is_read_at_most_once(bill: Any, tmp_path: Path) -> None:
    root = tmp_path / "app"
    (root / "web").mkdir(parents=True)
    (root / "web" / "requirements.txt").write_text("idna==3.7\n", encoding="utf-8")
    (root / "again").symlink_to(root / "web", target_is_directory=True)
    (root / "web" / "loop").symlink_to(root, target_is_directory=True)      # a loop
    run = bill(root)
    assert run.exit_code == 0, run.output
    assert [c["name"] for c in run.components] == ["idna"]


@pytest.mark.story(327)
@pytest.mark.skipif(sys.platform == "win32" or os.geteuid() == 0,
                    reason="file permissions as a user (root reads everything)")
def test_a_file_without_read_permission_is_named_not_read(bill: Any, tmp_path: Path) -> None:
    root = tmp_path / "app"
    root.mkdir()
    (root / "requirements.txt").write_text("idna==3.7\n", encoding="utf-8")
    locked = root / "web" / "package-lock.json"
    locked.parent.mkdir()
    (root / "web" / "package.json").write_text('{"name": "web"}', encoding="utf-8")
    locked.write_text('{"lockfileVersion": 3, "packages": {}}', encoding="utf-8")
    locked.chmod(0)
    try:
        run = bill(root)
    finally:
        locked.chmod(0o600)
    assert run.exit_code == 0, run.output
    assert "internal error" not in run.output
    assert [c["name"] for c in run.components] == ["idna"]
    # the closing output names it (its name only, as every unreadable file)
    assert "1 file(s) or folder(s) not read, no permission: package-lock.json" in run.output


@pytest.mark.story(327)
def test_no_pass_opens_a_path_outside_the_project(bill: Any, tmp_path: Path) -> None:
    """Every pass (CMake, lockfiles, FPGA, Yocto, Buildroot) with a link out of
    the project to a folder holding the files each of them reads; the audit
    events of the run name every file opened and every folder listed."""
    outside = _foreign(tmp_path / "outside")
    (outside / "requirements.txt").write_text("leaked==1.0\n", encoding="utf-8")
    (outside / "fpga.xpr").write_text("<Project/>\n", encoding="utf-8")
    shutil.copytree(FIX / "yocto_kirkstone104_excerpt" / "tmp", outside / "tmp", symlinks=True)
    shutil.copytree(FIX / "buildroot_zc706_2025_08_2", outside / "br")
    root = _project(tmp_path / "app")
    (root / "requirements.txt").write_text("idna==3.7\n", encoding="utf-8")
    for name in ("build-out", "deps", "hw", "yocto", "buildroot"):
        (root / name).symlink_to(outside, target_is_directory=True)
    (root / "linked.txt").symlink_to(outside / "requirements.txt")

    seen: list[str] = []
    watching = [True]

    def hook(event: str, args: tuple[Any, ...]) -> None:
        if watching[0] and event in ("open", "os.scandir", "os.listdir") and args:
            target = args[0]
            if isinstance(target, (str, bytes, os.PathLike)):
                seen.append(os.fsdecode(target))

    sys.addaudithook(hook)       # cannot be removed: switched off below
    try:
        run = bill(root)
    finally:
        watching[0] = False
    assert run.exit_code == 0, run.output
    out = str(outside.resolve())
    leaked = sorted({p for p in seen if os.path.realpath(p).startswith(out)})
    assert leaked == [], leaked
    assert len(seen) > 20, seen          # the hook saw the run
    # idna, and OpenSSL as the project's own option; nothing from outside
    assert sorted(_rows(run)) == [("OpenSSL", None, "optional"), ("idna", "3.7", "required")]
