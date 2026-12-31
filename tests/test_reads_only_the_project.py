"""#327: the tool reads only the folder it is given.

kunde4 (jw-pi3, 0.21.1, 03.12.2026): a project with OpenSSL only behind
WITH_TLS and a link to a foreign folder with a CMakeCache.txt got OpenSSL
1.0.1 as required; an unpacked Debian rootfs with ``var/run -> /run`` ended in
"internal error (PermissionError)" and left a diagnosis file in the folder.

The last test watches every file the run opens and every folder it lists
(Python's audit hooks: ``open``, ``os.scandir``, ``os.listdir``) while all
readers run on a project whose links lead to a folder full of build files.
"""

from __future__ import annotations

import io
import json
import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
from click.testing import CliRunner

from jochwacht_sbom.cli import main

if TYPE_CHECKING:
    from collections.abc import Iterator

posix_only = pytest.mark.skipif(sys.platform == "win32" or not hasattr(os, "symlink"),
                                reason="POSIX links and permissions")

CMAKE = """cmake_minimum_required(VERSION 3.16)
project(app C)
option(WITH_TLS "tls" OFF)
if(WITH_TLS)
  find_package(OpenSSL 1.0.1 REQUIRED)
endif()
add_executable(app main.c)
"""
FOREIGN_CACHE = "WITH_TLS:BOOL=ON\nOPENSSL_VERSION:STRING=1.0.1\n"


def _run(proj: Path, *args: str) -> Any:
    return CliRunner().invoke(main, [str(proj), "--sbom", str(proj.parent / "bill.json"), *args])


def _bill(proj: Path) -> dict[str, Any]:
    doc: dict[str, Any] = json.loads((proj.parent / "bill.json").read_text(encoding="utf-8"))
    return doc


@posix_only
def test_a_link_to_a_foreign_cmake_cache_changes_nothing(tmp_path: Path) -> None:
    foreign = tmp_path / "foreign"
    foreign.mkdir()
    (foreign / "CMakeCache.txt").write_text(FOREIGN_CACHE, encoding="utf-8")
    proj = tmp_path / "a"
    proj.mkdir()
    (proj / "CMakeLists.txt").write_text(CMAKE, encoding="utf-8")
    (proj / "ext").symlink_to(foreign, target_is_directory=True)
    res = _run(proj)
    out = " ".join(res.output.split())
    assert res.exit_code == 0, res.output
    assert "No components in the DEFAULT build" in out     # as without the link
    assert "Not followed, a link out of the scanned folder: ext" in out
    assert "1.0.1" not in out
    # with a component of its own the bill is written: the same as without
    # the link (0.21.1: OpenSSL 1.0.1 required, decided by the foreign cache)
    (proj / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    assert _run(proj).exit_code == 0
    with_link = _bill(proj)["components"]
    (proj / "ext").unlink()
    assert _run(proj).exit_code == 0
    assert with_link == _bill(proj)["components"]
    openssl = [c for c in with_link if c["name"] == "OpenSSL"]
    assert [c["scope"] for c in openssl] == ["optional"]


def _locked(monkeypatch: pytest.MonkeyPatch, *locked: Path) -> None:
    """*locked* cannot be read or listed, as without permission — also when
    the tests run as root, where chmod 0 locks nothing (suite CI, PR #433):
    os.access says no, listing and opening raise PermissionError."""
    keys = {str(p.resolve()) for p in locked}

    def hit(where: Any) -> bool:
        try:
            return str(Path(os.fsdecode(where)).resolve()) in keys
        except (TypeError, ValueError, OSError):
            return False

    access, listing, opening = os.access, Path.iterdir, io.open

    def fake_access(path: Any, mode: int, *args: Any, **kw: Any) -> bool:
        return False if hit(path) else access(path, mode, *args, **kw)

    def fake_iterdir(self: Path) -> Iterator[Path]:
        if hit(self):
            raise PermissionError(13, "Permission denied", str(self))
        return listing(self)

    def fake_open(file: Any, *args: Any, **kw: Any) -> Any:
        if hit(file):
            raise PermissionError(13, "Permission denied", str(file))
        return opening(file, *args, **kw)

    monkeypatch.setattr(os, "access", fake_access)
    monkeypatch.setattr(Path, "iterdir", fake_iterdir)
    monkeypatch.setattr(io, "open", fake_open)


@posix_only
def test_a_rootfs_with_a_link_to_an_unreadable_folder_runs_through(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = tmp_path / "run"
    (run / "cloud-init" / "share").mkdir(parents=True)
    _locked(monkeypatch, run / "cloud-init" / "share")
    rootfs = tmp_path / "rootfs"
    (rootfs / "var").mkdir(parents=True)
    (rootfs / "var" / "run").symlink_to(run, target_is_directory=True)
    (rootfs / "CMakeLists.txt").write_text("project(r C)\n", encoding="utf-8")
    res = _run(rootfs)
    assert res.exit_code == 0, res.output
    assert "internal error" not in res.output
    assert "Not followed, a link out of the scanned folder: var/run" in " ".join(
        res.output.split())
    assert not list(rootfs.glob("jochwacht-sbom-diagnosis*"))


def test_what_cannot_be_read_is_named_not_a_crash(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    proj = tmp_path / "p"
    (proj / "secret").mkdir(parents=True)
    (proj / "CMakeLists.txt").write_text(CMAKE, encoding="utf-8")
    lock = proj / "package-lock.json"
    lock.write_text('{"lockfileVersion": 3, "packages": {}}', encoding="utf-8")
    _locked(monkeypatch, lock, proj / "secret")
    res = _run(proj)
    out = " ".join(res.output.split())
    assert res.exit_code == 0, res.output
    assert ("2 file(s) or folder(s) not read, no permission: package-lock.json, secret"
            in out)
    assert not list(proj.glob("jochwacht-sbom-diagnosis*"))


class _Watch:
    """Every open/scandir/listdir of the run below *forbidden* (audit hooks
    stay for the process; this one records only while armed)."""

    forbidden: Path | None = None
    hits: list[tuple[str, str]] = []

    @classmethod
    def hook(cls, event: str, args: tuple[Any, ...]) -> None:
        if cls.forbidden is None or event not in ("open", "os.scandir", "os.listdir"):
            return
        if not args or not isinstance(args[0], (str, bytes, os.PathLike)):
            return
        try:
            where = Path(os.fsdecode(args[0])).resolve()
        except (OSError, RuntimeError, ValueError):
            return
        if where == cls.forbidden or cls.forbidden in where.parents:
            cls.hits.append((event, str(where)))


sys.addaudithook(_Watch.hook)


def _full_outside(out: Path) -> None:
    """A folder with something for every reader."""
    (out / "src").mkdir(parents=True)
    (out / "CMakeCache.txt").write_text(FOREIGN_CACHE, encoding="utf-8")
    (out / "src" / "CMakeLists.txt").write_text(CMAKE, encoding="utf-8")
    (out / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {}, "node_modules/evil": {"version": "6.6.6"}}}), encoding="utf-8")
    (out / "requirements.txt").write_text("evil==6.6.6\n", encoding="utf-8")
    (out / "go.mod").write_text("module x\n\ngo 1.22.1\n\nrequire evil.test/x v1.0.0\n",
                                encoding="utf-8")
    (out / "go.sum").write_text("evil.test/x v1.0.0 h1:x=\n", encoding="utf-8")
    (out / "design.hwh").write_text("<x/>", encoding="utf-8")
    (out / "BUILD.bazel").write_text("x", encoding="utf-8")
    images = out / "tmp" / "deploy" / "images" / "m"
    images.mkdir(parents=True)
    (images / "img-m.rootfs.manifest").write_text("evil m 6.6.6\n", encoding="utf-8")
    (images / "img-m.testdata.json").write_text("{}", encoding="utf-8")
    legal = out / "output" / "legal-info"
    legal.mkdir(parents=True)
    (legal / "manifest.csv").write_text("PACKAGE,VERSION\nevil,6.6.6\n", encoding="utf-8")
    (out / "output" / "images").mkdir()


@posix_only
def test_no_reader_opens_or_lists_anything_outside(tmp_path: Path) -> None:
    out = tmp_path / "outside"
    _full_outside(out)
    proj = tmp_path / "proj"
    (proj / "sub").mkdir(parents=True)
    (proj / "CMakeLists.txt").write_text(CMAKE, encoding="utf-8")
    (proj / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    (proj / "ext").symlink_to(out, target_is_directory=True)
    (proj / "tmp").symlink_to(out / "tmp", target_is_directory=True)
    (proj / "output").symlink_to(out / "output", target_is_directory=True)
    (proj / "sub" / "CMakeCache.txt").symlink_to(out / "CMakeCache.txt")
    (proj / "package-lock.json").symlink_to(out / "package-lock.json")
    (proj / "go.mod").symlink_to(out / "go.mod")
    (proj / "design.hwh").symlink_to(out / "design.hwh")
    _Watch.forbidden, _Watch.hits = out.resolve(), []
    try:
        res = _run(proj)
        dry = _run(proj, "--dry-run")
    finally:
        _Watch.forbidden = None
    assert res.exit_code == 0 and dry.exit_code == 0, res.output + dry.output
    assert _Watch.hits == []
    assert "evil" not in (proj.parent / "bill.json").read_text(encoding="utf-8")
    assert "bazel" not in res.output


@posix_only
def test_a_link_inside_to_a_folder_inside_is_read_once(tmp_path: Path) -> None:
    proj = tmp_path / "p"
    (proj / "web").mkdir(parents=True)
    lock = proj / "web" / "package-lock.json"
    lock.write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {}, "node_modules/left-pad": {"version": "1.3.0"}}}), encoding="utf-8")
    (proj / "again").symlink_to(proj / "web", target_is_directory=True)
    (proj / "web" / "loop").symlink_to(proj, target_is_directory=True)
    opened: list[str] = []

    def count(event: str, args: tuple[Any, ...]) -> None:
        if (event == "open" and args and isinstance(args[0], str)
                and Path(args[0]).name == "package-lock.json"
                and Path(args[0]).resolve() == lock.resolve() and _Watch.forbidden == lock):
            opened.append(args[0])

    sys.addaudithook(count)
    _Watch.forbidden = lock        # arms the counter; nothing lies below a file
    try:
        res = _run(proj)
    finally:
        _Watch.forbidden = None
    assert res.exit_code == 0, res.output
    assert len(opened) == 1, opened
    pads = [c for c in _bill(proj)["components"] if c["name"] == "left-pad"]
    assert len(pads) == 1


def test_the_readme_says_it() -> None:
    readme = " ".join((Path(__file__).resolve().parents[1] / "docs" / "safety.md")
                      .read_text(encoding="utf-8").split())
    assert ("A link that leads out of the scanned folder is not followed, and the run "
            "names it") in readme
    assert "A file or folder you may not read is named as not read; the run goes on." in readme
