"""#475: CMake names are read whole, and find_package's version is a minimum.

Measured 05.12.2026 on eclipse/paho.mqtt.cpp 561db58: find_package(
eclipse-paho-mqtt-c 1.3.14 REQUIRED) (CMakeLists.txt:105) became
"eclipse | - | pkg:generic/eclipse". Coordination 05.12.2026 (triage's
find): find_library NAMES, check_library_exists and find_path cut at "-" too
(libwebsockets 5c17d4ea: glib-2.0; mosquitto 6aaba32: microhttpd-dll). One
name rule, CMAKE_NAME, in the shared readers (suite #478, #480).
Fixtures: the real CMake files (SOURCE.md in each).
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX, props


def _copy(name: str, to: Path) -> Path:
    shutil.copytree(FIX / name, to, ignore=shutil.ignore_patterns("SOURCE.md"))
    return to


def _names(b: Any) -> set[str]:
    return {c["name"] for c in b.components}


@pytest.mark.story(475)
def test_paho_c_keeps_its_name_and_its_minimum(tmp_path: Path, bill: Any) -> None:
    b = bill(_copy("paho_mqtt_cpp_561db58", tmp_path / "paho.mqtt.cpp"))
    paho = next(c for c in b.components if c["name"] == "eclipse-paho-mqtt-c")
    assert "eclipse" not in _names(b)
    assert paho["purl"] == "pkg:generic/eclipse-paho-mqtt-c"
    assert "version" not in paho  # 1.3.14 is what it asks for, not what is built
    assert props(paho)["jochwacht:declared-range"] == ">=1.3.14"
    assert ("1 declared only as a range (eclipse-paho-mqtt-c >=1.3.14), not as the "
            "version installed") in b.output


@pytest.mark.story(475)
def test_find_library_and_find_path_of_libwebsockets_glib(tmp_path: Path,
                                                          bill: Any) -> None:
    b = bill(_copy("libwebsockets_5c17d4ea_glib", tmp_path / "glib"))
    assert "glib-2.0" in _names(b) and "glib" not in _names(b)


@pytest.mark.story(475)
def test_find_library_of_mosquitto(tmp_path: Path, bill: Any) -> None:
    b = bill(_copy("mosquitto_6aaba32", tmp_path / "src"))
    assert "microhttpd-dll" in _names(b) and "microhttpd" not in _names(b)
