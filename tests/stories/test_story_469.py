"""#469: an empty bill beside a build file without reader is never
"plausible".

Measured 05.12.2026 on ESP-IDF v5.4.1 examples/peripherals/lcd/i80_controller
(fixture esp_idf_v5.4.1_i80_controller): its CMake files were read, its
main/idf_component.yml (lvgl/lvgl 9.2.2) has no reader, and the run said
"No external components found … For a self-contained library that is
plausible." with exit 0. The rule of #300 holds on this path too.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX

from jochwacht_sbom.diagnosis import SUPPORT_ADDRESS

I80 = FIX / "esp_idf_v5.4.1_i80_controller"


@pytest.mark.story(469)
def test_the_esp_idf_example_ends_incomplete_never_plausible(tmp_path: Path,
                                                             bill: Any) -> None:
    proj = tmp_path / "i80_controller"
    shutil.copytree(I80, proj, ignore=shutil.ignore_patterns("SOURCE.md"))
    b = bill(proj)
    assert b.components == []
    assert "plausible" not in b.output
    assert "No external components found" not in b.output
    assert ("No components found in what could be read. Read 2 build file(s); build files "
            "this collector has no reader for are named at the end.") in b.output
    assert b.last_line == (
        "Bill incomplete: build files this collector has no reader for, what they declare "
        f"is not in the bill: esp-idf-components (1) — tell {SUPPORT_ADDRESS} if you "
        "need it.")
    assert b.exit_code == 0  # the code #300 set for an incomplete bill


@pytest.mark.story(469)
def test_without_the_unread_file_it_stays_plausible(tmp_path: Path, bill: Any) -> None:
    proj = tmp_path / "i80_controller"
    shutil.copytree(I80, proj, ignore=shutil.ignore_patterns("SOURCE.md"))
    (proj / "main" / "idf_component.yml").unlink()
    b = bill(proj)
    assert "For a self-contained library that is plausible." in b.output
    assert "Bill incomplete" not in b.output
    assert b.exit_code == 0


@pytest.mark.story(469)
def test_nothing_read_at_all_still_names_the_markers_once(tmp_path: Path,
                                                          bill: Any) -> None:
    proj = tmp_path / "esp32-fastled-webserver"
    shutil.copytree(FIX / "esp32_fastled_webserver_3013f86", proj,
                    ignore=shutil.ignore_patterns("SOURCE.md"))
    b = bill(proj)
    assert b.exit_code == 2
    assert "Build-system markers seen that jochwacht-sbom does not read yet: " \
           "platformio (1)." in b.output
    assert "Bill incomplete" not in b.output
