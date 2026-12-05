"""#470: embedded code this collector does not read is named at the end of
the run, with kind and place, never missing without a word.

Measured 05.12.2026 (the measurement of embedded code): pico-sdk 2.1.1 had
lwIP and mbedTLS as submodules, LiteOS_Lab f261f6b four copied libraries,
pico-sdk's Findpicotool.cmake a FetchContent_Populate, the Zephyr example
application a west import; none was in the bill and the run said nothing.
Fixtures: the real files of those projects (SOURCE.md in each).
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX

INCOMPLETE = "Bill incomplete: embedded code this collector does not read yet, not in the bill: "
HINT = " — declare what you ship of it in jochwacht-deps.yaml."


def _copy(name: str, to: Path) -> Path:
    shutil.copytree(FIX / name, to, ignore=shutil.ignore_patterns("SOURCE.md"))
    return to


def _embedded_line(output: str) -> str:
    start = output.index(INCOMPLETE)
    return output[start:output.index(HINT, start) + len(HINT)]


@pytest.mark.story(470)
def test_the_submodules_and_fetches_of_pico_sdk(tmp_path: Path, bill: Any) -> None:
    b = bill(_copy("pico_sdk_2.1.1", tmp_path / "pico-sdk"))
    assert _embedded_line(b.output) == INCOMPLETE + "; ".join([
        "submodule lib/tinyusb (pinned commit unknown)",
        "submodule lib/cyw43-driver (pinned commit unknown)",
        "submodule lib/lwip (pinned commit unknown)",
        "submodule lib/mbedtls (pinned commit unknown)",
        "submodule lib/btstack (pinned commit unknown)",
        "CMake ExternalProject_Add doc-pico-examples in docs/CMakeLists.txt (not read)",
        # both branches of its if() fetch the same: named once
        "CMake FetchContent_Populate pico_sdk in external/pico_sdk_import.cmake (not read)",
        "CMake FetchContent_Populate picotool in tools/Findpicotool.cmake (not read)",
    ]) + HINT
    # pioasm's ExternalProject_Add builds the SDK's own source: no fetch
    assert "pioasm" not in _embedded_line(b.output)


@pytest.mark.story(470)
def test_a_checked_out_submodule_is_named_once(tmp_path: Path, bill: Any) -> None:
    proj = _copy("pico_sdk_2.1.1", tmp_path / "pico-sdk")
    shutil.copytree(FIX / "liteos_lab_f261f6b" / "network" / "tcpip" / "lwip_socket" /
                    "lwip-2.0.3", proj / "lib" / "lwip")
    line = _embedded_line(bill(proj).output)
    assert line.count("lib/lwip") == 1 and "copied source" not in line


@pytest.mark.story(470)
def test_the_copied_libraries_of_liteos_lab(tmp_path: Path, bill: Any) -> None:
    b = bill(_copy("liteos_lab_f261f6b", tmp_path / "LiteOS_Lab"))
    assert _embedded_line(b.output) == INCOMPLETE + "; ".join([
        "copied source cJSON (cJSON, version unknown)",
        "copied source network/dtls/mbedtls/mbedtls-2.16.2 (mbedTLS, version unknown)",
        "copied source network/mqtt/paho_mqtt/paho (paho.mqtt.embedded-c, version unknown)",
        "copied source network/tcpip/lwip_socket/lwip-2.0.3 (lwIP, version unknown)",
    ]) + HINT
    assert b.exit_code == 0


@pytest.mark.story(470)
def test_the_west_import_of_the_zephyr_example(tmp_path: Path, bill: Any) -> None:
    b = bill(_copy("zephyr_example_application_38a6d9b", tmp_path / "app"))
    # boards/vendor/ is the project's own board (board.yml), not vendored code
    assert b.last_line == (INCOMPLETE + "west import zephyr: cmsis_6, hal_nordic, hal_stm32 "
                           "in west.yml (not followed)" + HINT)


@pytest.mark.story(470)
def test_the_submodule_of_paho_mqtt_cpp_beside_components(tmp_path: Path,
                                                          bill: Any) -> None:
    b = bill(_copy("paho_mqtt_cpp_561db58", tmp_path / "paho.mqtt.cpp"))
    assert b.components  # the hint comes on the path with a bill too
    # a copy is no git work tree: the pinned commit is unknown (#471 reads it)
    assert b.last_line == (INCOMPLETE + "submodule externals/paho.mqtt.c (pinned commit "
                           "unknown)" + HINT)


@pytest.mark.story(470)
def test_a_vendor_folder_is_named_though_not_searched(tmp_path: Path, bill: Any) -> None:
    proj = tmp_path / "fw"
    (proj / "vendor" / "cjson").mkdir(parents=True)
    (proj / "CMakeLists.txt").write_text("project(fw C)\n", encoding="utf-8")
    shutil.copy(FIX / "liteos_lab_f261f6b" / "cJSON" / "cJSON.c", proj / "vendor" / "cjson")
    b = bill(proj)
    assert "plausible" not in b.output
    assert b.last_line == INCOMPLETE + "vendor vendor/ (not searched)" + HINT


@pytest.mark.story(470)
def test_go_and_composer_vendor_and_a_plain_project_say_nothing(tmp_path: Path,
                                                                bill: Any) -> None:
    go = tmp_path / "go"
    (go / "vendor").mkdir(parents=True)
    (go / "go.mod").write_text("module example.com/x\n\ngo 1.22\n", encoding="utf-8")
    (go / "vendor" / "modules.txt").write_text("", encoding="utf-8")
    php = tmp_path / "php"
    (php / "vendor").mkdir(parents=True)
    (php / "composer.json").write_text('{"require": {}}', encoding="utf-8")
    plain = tmp_path / "plain"
    plain.mkdir()
    (plain / "requirements.txt").write_text("six==1.16.0\n", encoding="utf-8")
    for proj in (go, php, plain):
        assert "embedded code" not in bill(proj).output, proj.name
