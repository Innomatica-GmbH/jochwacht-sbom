"""#703 (S5): what a configured CMake build read, a cross build (shared
module sbom/cmake_build_dir.py, the twin of the suite's). Real build folders
of libwebsockets 5154ecd (tests/fixtures/libwebsockets_5154ecd*/SOURCE.md).
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from click.testing import CliRunner

from jochwacht_sbom.cli import main
from jochwacht_sbom.sbom.cmake_build_dir import files_read, is_cross
from jochwacht_sbom.sbom.cmake_conditions import build_cmake_context, find_dependencies

FIX = Path(__file__).resolve().parent / "fixtures"
LWS = FIX / "libwebsockets_5154ecd"
HOME = "/home/build/src/libwebsockets"     # the recorded folder: it does not exist


def test_the_build_names_the_files_it_read() -> None:
    read, where = files_read(LWS / "build", HOME)
    assert where == "CMakeFiles/Makefile.cmake" and read is not None
    assert {"CMakeLists.txt", "lib/tls/CMakeLists.txt"} <= read
    assert "lib/event-libs/libevent/CMakeLists.txt" not in read
    ninja, where = files_read(FIX / "libwebsockets_5154ecd_ninja" / "build-ninja", HOME)
    assert where == "build.ninja" and ninja == read and len(read) == 528


def test_a_cross_build_says_so() -> None:
    assert is_cross(FIX / "libwebsockets_5154ecd_cross" / "build-arm")
    assert not is_cross(LWS / "build")


def test_a_find_library_that_found_nothing_is_not_in_the_build() -> None:
    ctx = build_cmake_context(LWS)
    text = (LWS / "CMakeLists.txt").read_text(encoding="utf-8")
    cap = next(h for h in find_dependencies(text, ctx, source=LWS / "CMakeLists.txt")
               if h.name == "cap")
    assert cap.state == "absent" and "LIBCAP_LIBRARIES-NOTFOUND" in cap.why
    ctx.cache["LIBCAP_LIBRARIES"] = "/usr/lib/x86_64-linux-gnu/libcap.so"   # counter-check
    cap = next(h for h in find_dependencies(text, ctx, source=LWS / "CMakeLists.txt")
               if h.name == "cap")
    assert cap.state == "present" and not cap.why


@pytest.mark.parametrize(("build", "asks_host"), [("build", True), ("build-arm", False)])
def test_a_cross_build_asks_this_machine_nothing(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, build: str, asks_host: bool) -> None:
    from jochwacht_sbom.sbom import sysresolve

    asked: list[int] = []
    monkeypatch.setattr(sysresolve, "resolve_system_libraries",
                        lambda deps: asked.append(len(deps)) or 0)
    src = tmp_path / "lws"
    shutil.copytree(LWS, src, ignore=shutil.ignore_patterns("build"))
    shutil.copytree(LWS / "build" if build == "build"
                    else FIX / "libwebsockets_5154ecd_cross" / "build-arm", src / build)
    res = CliRunner().invoke(main, [str(src), "--sbom", str(tmp_path / "o.json"), "--no-send"])
    assert res.exit_code == 0, res.output
    assert bool(asked) is asks_host


def test_a_list_that_places_nothing_says_nothing() -> None:
    """On Windows the Linux paths placed nothing: every file was "not read"."""
    assert files_read(LWS / "build", "/elsewhere/libwebsockets") == (None, "")


def test_a_list_written_on_windows_is_read_on_every_platform(tmp_path: Path) -> None:
    build = tmp_path / "build" / "CMakeFiles"
    build.mkdir(parents=True)
    text = (LWS / "build" / "CMakeFiles" / "Makefile.cmake").read_text(encoding="utf-8")
    (build / "Makefile.cmake").write_text(text.replace(HOME, "C:/src/LWS"), encoding="utf-8")
    read, _ = files_read(tmp_path / "build", "C:/src/lws")      # drive paths: any case
    assert read == files_read(LWS / "build", HOME)[0] and len(read) == 528
