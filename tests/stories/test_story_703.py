"""#703 (S5 of epic #706): what a configured CMake build read, a cross build.

Measured 08.12.2026 on libwebsockets 5154ecd with real build folders
(cmake 3.28.3): native, and cross for aarch64. jochwacht-sbom 0.23.0 called
libevent and mbedtls "optional" or dropped them, although the build never
read their CMake files; it dropped branches the cache switched off without a
word; and for the cross build it took GnuTLS 3.8.3 "required" from the
host's pkg-config. Now a dependency of a file the build did not read is
excluded, "not in the build", and a cross build asks this machine nothing.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX, props, scope, valid_cyclonedx

UNREAD = "not in the build: the configured build did not read this file"


def _tree(tmp_path: Path, build: str) -> Path:
    src = tmp_path / "lws"
    shutil.copytree(FIX / "libwebsockets_5154ecd", src,
                    ignore=shutil.ignore_patterns("build", "SOURCE.md"))
    shutil.copytree(FIX / "libwebsockets_5154ecd" / "build" if build == "build"
                    else FIX / "libwebsockets_5154ecd_cross" / "build-arm", src / build)
    return src


def _by(b: Any) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for c in b.components:
        out.setdefault(c["name"], []).append(c)
    return out


@pytest.mark.story(703)
def test_native_what_the_build_did_not_read_is_not_in_the_build(
        tmp_path: Path, bill: Any) -> None:
    b = bill(_tree(tmp_path, "build"))
    assert b.exit_code == 0, b.output
    c = _by(b)
    # pico_sdk: FetchContent in cmake/pico_sdk_import.cmake, a module (#474)
    for name in ("event", "event2", "mbedtls", "mbedx509", "Freetype", "pico_sdk"):
        (comp,) = c[name]
        assert scope(comp) == "excluded" and "version" not in comp, name
        assert props(comp)["jochwacht:not-shipped-reason"] == UNREAD
        assert props(comp)["jochwacht:not-in-build"] == "build/CMakeFiles/Makefile.cmake"
    # dropped before without a word: a branch the cache switches off
    (wolfssl,) = c["wolfssl"]
    assert props(wolfssl)["jochwacht:not-shipped-reason"].startswith(
        "not in the build: the configured build does not take this branch")
    # in the top file (read) and in plugin-standalone (not read): one row
    assert len(c["Git"]) == 1
    assert [x["name"] for x in b.components if scope(x) == "required"] == ["OpenSSL"]
    assert not [x["name"] for x in b.components if scope(x) == "optional"]
    valid_cyclonedx(b.doc)


@pytest.mark.story(703)
def test_cross_build_asks_this_machine_nothing(tmp_path: Path, bill: Any) -> None:
    """GnuTLS 3.8.3 "required" was the build host's version."""
    b = bill(_tree(tmp_path, "build-arm"))
    assert b.exit_code == 0, b.output
    (gnutls,) = _by(b)["GnuTLS"]
    assert scope(gnutls) == "excluded" and "version" not in gnutls
    assert not [x["name"] for x in b.components if scope(x) == "required"]
    assert not [x["name"] for x in b.components
                if x.get("version") and x["name"] != "Git"]   # Git: the host tool


@pytest.mark.story(703)
def test_without_the_list_of_files_read_as_before(
        tmp_path: Path, bill: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """Counter-check: the same build without CMakeFiles/Makefile.cmake does
    not say which files it read; libevent is an alternative as before."""
    monkeypatch.setenv("JOCHWACHT_NO_SYSRESOLVE", "1")
    src = _tree(tmp_path, "build")
    (src / "build" / "CMakeFiles" / "Makefile.cmake").unlink()
    b = bill(src)
    (event,) = _by(b)["event"]
    assert scope(event) == "optional"
    assert UNREAD not in str(b.doc)
