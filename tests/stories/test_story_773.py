"""#773: without a build folder the collector guesses no version.

The host lookup (sysresolve) filled versions of the machine that runs the
collector into components the sources name without one: openvpn 7812694
without its build folder got p11-kit-1 0.25.3 on one machine and nothing on
the GitHub runner. The version installed there is not the product's. Now
the lookup runs only beside a native build folder of this machine (a CMake
cache, a configured Meson build, a completed configure run); without one the
component keeps "version missing". The real sources, the host lookup on.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX
from test_story_704 import PKG_CONFIG, SYSROOT, _place

OPENVPN = "openvpn_7812694_configure"


@pytest.fixture
def asked(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The real lookup, with a record of the names it was asked for."""
    from jochwacht_sbom.sbom import sysresolve

    monkeypatch.delenv("JOCHWACHT_NO_SYSRESOLVE", raising=False)
    real = sysresolve.resolve_system_libraries
    names: list[str] = []

    def spy(deps: list[Any]) -> int:
        names.extend(d.name for d in deps)
        return real(deps)

    monkeypatch.setattr(sysresolve, "resolve_system_libraries", spy)
    return names


@pytest.mark.story(773)
def test_openvpn_without_its_build_folder_gets_no_version_of_this_machine(
        bill: Any, tmp_path: Path, asked: list[str]) -> None:
    src = tmp_path / "openvpn"
    shutil.copytree(FIX / OPENVPN, src, ignore=shutil.ignore_patterns("build"))
    run = bill(src)
    assert run.exit_code == 0
    assert asked == []                                  # this machine is not asked
    native = [c for c in run.components
              if c.get("purl", "").startswith(("pkg:generic/", "pkg:cmake/"))]
    assert native and not [c["name"] for c in native if c.get("version")]


@pytest.mark.story(773)
@pytest.mark.skipif(PKG_CONFIG is None or sys.platform == "win32",
                    reason="pkg-config of this machine")
def test_beside_its_configure_run_this_machine_is_asked(
        bill: Any, tmp_path: Path, asked: list[str]) -> None:
    """Counter-check: the configure run of this machine (story 704) is a build folder."""
    src = tmp_path / "openvpn"
    shutil.copytree(FIX / OPENVPN, src)
    shutil.copytree(SYSROOT, tmp_path / "sysroot")
    _place(src / "build" / "config.log", tmp_path / "sysroot")
    run = bill(src)
    assert run.exit_code == 0
    assert asked
