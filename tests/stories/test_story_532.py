"""#532: PlatformIO's extends and ${…} are followed, as PlatformIO does.

#523 made what stands only in [env:<board>] sections optional; what stood
in a base section the boards extend stayed required, too broad
(meshtastic 093b8fd: 81 of 140 libraries). Now every board's lib_deps,
platform and platform_packages are resolved within platformio.ini and its
extra_configs — statically, nothing run, as platformio-core
project/config.py (walk_options, ${section.option}, ${this.…}); a missing
extends target is skipped as PlatformIO skips it, ${sysenv.…} and a cycle
are not resolved: those entries stay as declared, named. An extra_configs
file is read with its project, not alone. Expectations measured with
PlatformIO 6.2.0's own ProjectConfig on the same files. What no board
reaches is excluded, "platformio: used by no build environment"
(coordination 05.12.2026); none of 20 real projects measured has such an
entry (PlatformIO agrees), the unit test holds the case.
"""

from __future__ import annotations

from typing import Any

import pytest
from storykit import FIX, props


def _boards(comp: dict[str, Any]) -> list[str]:
    return [p["value"] for p in comp.get("properties", []) if p["name"] == "jochwacht:condition"]


@pytest.mark.story(532)
def test_meshtastic_base_sections_by_inheritance(bill: Any) -> None:
    run = bill(FIX / "meshtastic_093b8fd")
    by = {c["purl"]: c for c in run.components}
    # [esp32_base] lib_deps: before required, now the 154 boards that reach it
    xpowers = by["pkg:generic/lewisxhe/XPowersLib@0.3.3"]
    assert xpowers["scope"] == "optional" and len(_boards(xpowers)) == 154
    one = by["pkg:github/meshtastic/OneButton@fa352d668c53f290cfa480a5f79ad422cd828c70"]
    assert one["scope"] == "required" and not _boards(one)       # all 285 boards
    out = " ".join(run.output.split())
    assert "not resolved (" not in out          # every board of meshtastic resolved
    assert "Found 12 components +143 conditional (platformio)" in out


@pytest.mark.story(532)
def test_marlin_inherited_platforms_and_frameworks(bill: Any) -> None:
    by = {c["purl"]: c for c in bill(FIX / "marlin_f4b698a").components}
    esp = by["pkg:generic/platformio/espressif32@2.1.0"]
    assert _boards(esp) == ["env:FYSETC_E4", "env:PANDA", "env:esp32_idf3", "env:godi_esp32"]
    # the registry framework and a fork's archive of the same name are two
    # (#519); the fork shadowed the registry one, by name
    registry = by["pkg:generic/platformio/framework-arduinoststm32"]
    assert len(_boards(registry)) == 145
    assert props(registry)["jochwacht:declared-range"] == "~4.20600.231001"
    assert len(_boards(by["pkg:github/MarlinFirmware/Arduino_Core_STM32"])) == 16


@pytest.mark.story(532)
def test_openmqttgateway_references_ignore_case(bill: Any) -> None:
    # ${libraries.rfWeatherStation}: configparser keeps option names
    # lower-case, PlatformIO looks them up so; all 88 boards resolve
    run = bill(FIX / "openmqttgateway_68b4d60")
    [ws] = [c for c in run.components if c["purl"] == "pkg:generic/WeatherStationDataRx@0.3.1"]
    assert _boards(ws) == ["env:esp32dev-all-test", "env:esp32dev-weatherstation",
                           "env:nodemcuv2-weatherstation"]
    assert "not resolved (" not in " ".join(run.output.split())
