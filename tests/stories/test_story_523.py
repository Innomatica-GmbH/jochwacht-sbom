"""#523: a PlatformIO library for some boards only is optional.

A platformio.ini builds one firmware per [env:<board>]. What stands only
in [env:<board>] sections is built for those boards only; it stood as
required. meshtastic 093b8fd: 52 of 140 libraries only in board sections.
Now optional, every board its own jochwacht:condition property
(coordination 05.12.2026: nothing shortened, no list in one value).
What stands in [env] (every board) or in a base section (extends and
${…} are not resolved) stays; a project with one board has nothing to
choose. Real cases: every *.ini of meshtastic; esp32-fastled (#473),
FastLED only for one of two boards.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

import pytest
from storykit import FIX, props


def _libraries(comps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [c for c in comps if "jochwacht:platform" not in props(c)
            and not c["name"].startswith(("framework-", "toolchain-", "tool-"))]


@pytest.mark.story(523)
def test_meshtastic_board_libraries_are_optional(bill: Any) -> None:
    libs = _libraries(bill(FIX / "meshtastic_093b8fd").components)
    # since #532 extends and ${…} are followed: 9 of 140 for all 285 boards
    assert Counter(c["scope"] for c in libs) == Counter({"required": 9, "optional": 131})
    by = {c["name"]: c for c in libs}
    assert props(by["STK8xxx-Accelerometer"])["jochwacht:condition"] == \
        "env:radiomaster_900_bandit"
    purls = {c["purl"]: c for c in libs}
    epd = purls["pkg:github/meshtastic/GxEPD2@c7eb4c3c167cf396ef4f541cc5d4c6aa42f3c46b"]
    boards = [p["value"] for p in epd["properties"] if p["name"] == "jochwacht:condition"]
    assert len(boards) == 19 and len(set(boards)) == 19      # #532: PlatformIO says 19
    assert all(b.startswith("env:") and "," not in b for b in boards)
    assert by["OneButton"]["scope"] == "required"            # [env]: every board


@pytest.mark.story(523)
def test_fastled_for_one_of_two_boards(bill: Any) -> None:
    [fastled] = [c for c in bill(FIX / "esp32_fastled_webserver_3013f86").components
                 if c["name"] == "FastLED"]
    assert fastled["scope"] == "optional"
    assert props(fastled)["jochwacht:condition"] == "env:adafruit_qtpy_esp32s3_n4r2"


@pytest.mark.story(523)
def test_the_upload_carries_one_condition_per_board(tmp_path: Any) -> None:
    # coordination 05.12.2026: in what goes to the cloud as well, one
    # jochwacht:condition per board, never a joined list
    import json

    from click.testing import CliRunner

    from jochwacht_sbom.cli import main

    out = tmp_path / "upload.json"
    res = CliRunner().invoke(main, [str(FIX / "meshtastic_093b8fd"), "--sbom",
                                    str(tmp_path / "b.json"), "--output", str(out)])
    assert out.is_file(), res.output
    doc = json.loads(out.read_text(encoding="utf-8"))
    [epd] = [c for c in doc["components"]
             if c.get("purl") == "pkg:github/meshtastic/GxEPD2@"
                                 "c7eb4c3c167cf396ef4f541cc5d4c6aa42f3c46b"]
    boards = [p["value"] for p in epd["properties"] if p["name"] == "jochwacht:condition"]
    assert len(boards) == 19 and all("," not in b for b in boards)
    every = [p["value"] for c in doc["components"] for p in c.get("properties", [])
             if p["name"] == "jochwacht:condition" and p["value"].startswith("env:")]
    assert every and not [v for v in every if "," in v]       # no joined list anywhere
