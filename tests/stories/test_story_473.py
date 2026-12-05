"""#473: idf_component.yml, dependencies.lock, platformio lib_deps,
library.json and library.properties are read.

Measured 05.12.2026: all were markers without a reader. ESP-IDF v5.4.1
i80_controller (lvgl/lvgl "9.2.2") ended with an empty bill,
esp32-fastled-webserver (lib_deps fastled/FastLED @ 3.5.0) with exit 2,
tesla-ble's library.json (nanopb/Nanopb ^0.4.91) was not even a marker.
Fixtures: the real files (SOURCE.md in each).
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX, props


def _bill(bill: Any, name: str, tmp_path: Path) -> Any:
    shutil.copytree(FIX / name, tmp_path / name, ignore=shutil.ignore_patterns("SOURCE.md"))
    return bill(tmp_path / name)


def _by_name(b: Any) -> dict[str, dict[str, Any]]:
    return {c["name"]: c for c in b.components}


@pytest.mark.story(473)
def test_lvgl_from_the_esp_idf_example(tmp_path: Path, bill: Any) -> None:
    b = _bill(bill, "esp_idf_v5.4.1_i80_controller", tmp_path)
    [lvgl] = b.components
    assert (lvgl["name"], lvgl["version"], lvgl["purl"]) == \
        ("lvgl", "9.2.2", "pkg:generic/lvgl/lvgl@9.2.2")
    assert "Bill incomplete" not in b.output


@pytest.mark.story(473)
def test_fastled_from_lib_deps(tmp_path: Path, bill: Any) -> None:
    b = _bill(bill, "esp32_fastled_webserver_3013f86", tmp_path)
    assert b.exit_code == 0
    # #522: the platform it builds on besides (platform = espressif32)
    assert len(b.components) == 2
    fastled, platform = (next(c for c in b.components if c["name"] == n)
                         for n in ("FastLED", "espressif32"))
    assert (fastled["name"], fastled["version"], fastled["purl"]) == \
        ("FastLED", "3.5.0", "pkg:generic/fastled/FastLED@3.5.0")
    assert (platform["name"], platform["purl"], props(platform)["jochwacht:platform"]) == \
        ("espressif32", "pkg:generic/platformio/espressif32", "platformio")


@pytest.mark.story(473)
def test_nanopb_stays_a_range_and_idf_is_the_platform(tmp_path: Path, bill: Any) -> None:
    comps = _by_name(_bill(bill, "tesla_ble_67ec5c7", tmp_path))
    nanopb = comps["Nanopb"]
    assert "version" not in nanopb
    assert nanopb["purl"] == "pkg:generic/nanopb/Nanopb"
    assert props(nanopb)["jochwacht:declared-range"] == "^0.4.91"
    idf = comps["esp-idf"]
    assert "version" not in idf
    assert props(idf)["jochwacht:declared-range"] == ">=5.0.1"
    assert props(idf)["jochwacht:platform"] == "esp-idf"


@pytest.mark.story(473)
def test_the_lock_wins_over_the_manifests(tmp_path: Path, bill: Any) -> None:
    # AtlasCube: components/display asks lvgl ^9.2.2, components/network
    # mdns ^1.8.0; the lock resolved 9.2.2 and 1.11.1, and a transitive
    # cmake_utilities 0.5.3
    comps = _by_name(_bill(bill, "atlascube_e1d014f", tmp_path))
    assert comps["lvgl"]["version"] == "9.2.2"
    assert comps["mdns"]["purl"] == "pkg:generic/espressif/mdns@1.11.1"
    assert comps["cmake_utilities"]["version"] == "0.5.3"
    assert comps["esp-idf"]["version"] == "5.5.4"
    assert not any("jochwacht:declared-range" in props(c) for c in comps.values())


@pytest.mark.story(473)
def test_the_revision_is_no_part_of_the_version(tmp_path: Path, bill: Any) -> None:
    # M5MonsterC5: espressif/qrcode 0.1.0~2 in dependencies.lock
    comps = _by_name(_bill(bill, "m5monsterc5_e2a1f37", tmp_path))
    assert comps["qrcode"]["version"] == "0.1.0"
    assert comps["qrcode"]["purl"] == "pkg:generic/espressif/qrcode@0.1.0"
    assert props(comps["qrcode"])["jochwacht:idf-component-revision"] == "2"
    assert comps["esp-idf"]["purl"] == "pkg:github/espressif/esp-idf@v6.0.0"


@pytest.mark.story(473)
def test_an_arduino_library_names_what_it_depends_on(tmp_path: Path, bill: Any) -> None:
    comps = _by_name(_bill(bill, "blynk_library_ec057ec", tmp_path))
    assert list(comps) == ["BlynkNcpDriver"]   # Blynk 1.4.0 is the library itself
    assert comps["BlynkNcpDriver"]["purl"] == "pkg:generic/BlynkNcpDriver"
