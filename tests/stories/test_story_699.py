"""#699: a Lua project ends with a bill, not with "no build system".

Measured 08.12.2026: jochwacht-sbom 0.22.0 and 0.23.0 on lua/lua 84f4a37
ended with exit 2, "No supported build system found in this directory". Lua
builds with a plain ``makefile`` (lower case); the build-file patterns named
only ``Makefile``, though GNU make reads ``GNUmakefile``, ``makefile`` and
``Makefile``. Renamed to ``Makefile`` the same tree gave a bill.

The real makefile of Lua (tests/fixtures/lua_84f4a37): it links -lm and -ldl,
system libraries, so the bill is empty and says why that is plausible.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX


@pytest.mark.story(699)
def test_lua_gets_a_bill(tmp_path: Path, bill: Any) -> None:
    proj = tmp_path / "lua"
    shutil.copytree(FIX / "lua_84f4a37", proj)
    b = bill(proj)
    assert b.exit_code == 0, b.output
    assert b.doc.get("bomFormat") == "CycloneDX"
    assert b.components == []
    assert "No supported build system" not in b.output
    assert "Read 1 build file(s)" in b.output


@pytest.mark.story(699)
def test_a_file_make_does_not_read_stays_no_build_system(tmp_path: Path, bill: Any) -> None:
    """The counter-check: the same makefile as makefile.txt is no build file."""
    proj = tmp_path / "notes"
    proj.mkdir()
    shutil.copy(FIX / "lua_84f4a37" / "makefile", proj / "makefile.txt")
    b = bill(proj)
    assert b.exit_code == 2
    assert "No supported build system" in b.output
