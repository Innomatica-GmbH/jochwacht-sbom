"""#520: ESP-IDF rules, matches and require: no make a dependency optional.

idf_component.yml can use a dependency for some targets only (rules:
- if: target in [esp32p4]; matches picks a version by the first if that
holds) or download it without adding it to the requirements (require:
"no"). The reader ignored all three: xiaozhi-esp32 64fce18, 26 of 68
dependencies only for some targets, all required; esp-box aae1b7a's bsp,
three boards with require: "no", required, and esp-box-3 lost as one with
esp-box (the normalised name cut "-3"). Now optional, the condition as
jochwacht:condition. A dependencies.lock, where there is one, still wins:
it is resolved for its target. Real cases: xiaozhi's main manifest,
esp-box's bsp with an example.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

import pytest
from storykit import FIX, props


def _idf(comps: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {c["name"]: c for c in comps if props(c).get("jochwacht:ecosystem") == "esp-idf"}


@pytest.mark.story(520)
def test_xiaozhi_target_rules_are_conditions(bill: Any) -> None:
    c = _idf(bill(FIX / "xiaozhi_esp32_64fce18").components)
    assert Counter(x["scope"] for x in c.values()) == Counter({"required": 42, "optional": 26})
    assert props(c["ip101"])["jochwacht:condition"] == "if: target in [esp32p4]"
    assert props(c["ip101"])["jochwacht:declared-range"] == "^1.1.0"
    assert c["ip101"]["purl"] == "pkg:generic/espressif/ip101"
    assert c["esp_lcd_sh8601"]["scope"] == "required"           # no rule


@pytest.mark.story(520)
def test_esp_box_boards_with_require_no(bill: Any) -> None:
    c = _idf(bill(FIX / "esp_box_aae1b7a").components)
    for board, rng in (("esp-box", "3.0.*"), ("esp-box-lite", "2.0.*"), ("esp-box-3", "1.1.*")):
        assert c[board]["scope"] == "optional", board
        assert props(c[board])["jochwacht:condition"] == "require: no", board
        assert props(c[board])["jochwacht:declared-range"] == rng, board
        assert c[board]["purl"] == f"pkg:generic/espressif/{board}", board
    assert c["button"]["scope"] == "required"
