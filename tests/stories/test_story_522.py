"""#522: the PlatformIO platform and its packages are in the bill.

The platform brings the framework the firmware is built on (Arduino
core, ESP-IDF); platform_packages override it or add toolchains. Neither
was read: in meshtastic 093b8fd the platforms (platformio/nordicnrf52@
11.1.0, pioarduino's platform-espressif32 55.03.312-1, …) and the
frameworks (arduino-pico 6.1.0, …) were missing, while ESP-IDF's idf is
the component esp-idf. Now a platform is a component with
jochwacht:platform; which framework it brings stands in its platform.json,
not read: jochwacht:not-resolved-reason says so. A framework package
ships; a toolchain or tool package is excluded. Real case: every *.ini of
meshtastic.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

import pytest
from storykit import FIX, props

REASON = "PlatformIO platform: the framework it brings (its platform.json) is not read"
TOOL = "PlatformIO platform package: a tool to build with, not shipped"


@pytest.mark.story(522)
def test_meshtastic_platforms_and_packages(bill: Any) -> None:
    comps = bill(FIX / "meshtastic_093b8fd").components
    platforms = {c["purl"]: c for c in comps if props(c).get("jochwacht:platform") == "platformio"}
    assert len(platforms) == 7
    nrf = platforms["pkg:generic/platformio/nordicnrf52@11.1.0"]
    assert props(nrf)["jochwacht:not-resolved-reason"] == REASON
    assert nrf["scope"] in ("required", "optional")      # #523: per board
    assert "pkg:github/pioarduino/platform-espressif32@55.03.312-1" in platforms
    packages = [c for c in comps if c["name"].startswith(("framework-", "toolchain-", "tool-"))]
    # five frameworks ship (#523: two of them for some boards only, optional)
    assert Counter(c["scope"] == "excluded" for c in packages) == Counter({False: 5, True: 3})
    by = {c["purl"]: c for c in packages}
    assert by["pkg:github/earlephilhower/arduino-pico@6.1.0"]["name"] == "framework-arduinopico"
    gcc = by["pkg:generic/platformio/toolchain-gccarmnoneeabi@1.120301.0"]
    assert props(gcc)["jochwacht:not-shipped-reason"] == TOOL


@pytest.mark.story(522)
def test_marlin_platform_per_board_and_exact_version(bill: Any) -> None:
    # a platform of one board carries its condition (#523); a version only
    # where it is exact, a range stays a range
    by = {c["purl"]: c for c in bill(FIX / "marlin_f4b698a").components}
    idf3 = by["pkg:generic/platformio/espressif32@2.1.0"]
    assert idf3["version"] == "2.1.0" and idf3["scope"] == "optional"
    assert [p["value"] for p in idf3["properties"] if p["name"] == "jochwacht:condition"] == \
        ["env:FYSETC_E4", "env:PANDA", "env:esp32_idf3", "env:godi_esp32"]  # #532: extends
    avr = by["pkg:generic/platformio/atmelavr"]
    assert "version" not in avr
    assert props(avr)["jochwacht:declared-range"] == "~4.0.1"
