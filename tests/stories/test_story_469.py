"""#469: an empty bill beside a build file without reader is never
"plausible".

Measured 05.12.2026 on ESP-IDF v5.4.1 examples/peripherals/lcd/i80_controller
(fixture esp_idf_v5.4.1_i80_controller): its CMake files were read, its
main/idf_component.yml (lvgl/lvgl 9.2.2) has no reader, and the run said
"No external components found … For a self-contained library that is
plausible." with exit 0. The rule of #300 holds on this path too.

Since #473 reads idf_component.yml, that example has a component; the rule is
proven on a build file that still has no reader, the STM32CubeMX project of
prtzl/stm32 (fixture stm32_template_a071894: CMakeLists.txt read, the .ioc
not; measured the same three ways before this change).
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX

from jochwacht_sbom.diagnosis import SUPPORT_ADDRESS

STM = FIX / "stm32_template_a071894"


@pytest.mark.story(469)
def test_the_stm32_project_ends_incomplete_never_plausible(tmp_path: Path,
                                                           bill: Any) -> None:
    proj = tmp_path / "stm32"
    shutil.copytree(STM, proj, ignore=shutil.ignore_patterns("SOURCE.md"))
    b = bill(proj)
    assert b.components == []
    assert "plausible" not in b.output
    assert "No external components found" not in b.output
    assert ("No components found in what could be read. Read 1 build file(s); what this "
            "collector does not read is named at the end.") in b.output
    assert b.last_line == (
        "Bill incomplete: build files this collector has no reader for, what they declare "
        f"is not in the bill: stm32cubemx (1) — tell {SUPPORT_ADDRESS} if you "
        "need it.")
    assert b.exit_code == 0  # the code #300 set for an incomplete bill


@pytest.mark.story(469)
def test_without_the_unread_file_it_stays_plausible(tmp_path: Path, bill: Any) -> None:
    proj = tmp_path / "stm32"
    shutil.copytree(STM, proj, ignore=shutil.ignore_patterns("SOURCE.md"))
    (proj / "STM32-project-template.ioc").unlink()
    b = bill(proj)
    assert "For a self-contained library that is plausible." in b.output
    assert "Bill incomplete" not in b.output
    assert b.exit_code == 0


@pytest.mark.story(469)
def test_nothing_read_at_all_still_names_the_markers_once(tmp_path: Path,
                                                          bill: Any) -> None:
    proj = tmp_path / "stm32-ioc-only"
    proj.mkdir()
    shutil.copy(STM / "STM32-project-template.ioc", proj)
    b = bill(proj)
    assert b.exit_code == 2
    assert "Build-system markers seen that jochwacht-sbom does not read yet: " \
           "stm32cubemx (1)." in b.output
    assert "Bill incomplete" not in b.output
