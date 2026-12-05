"""#474: FetchContent_Populate and ExternalProject_Add are read like
FetchContent_Declare, also in *.cmake modules.

Measured 05.12.2026: pico-sdk 2.1.1 tools/Findpicotool.cmake fetches picotool
with FetchContent_Populate (GIT_TAG develop), docs/CMakeLists.txt
doc-pico-examples with ExternalProject_Add (GIT_TAG master); neither was
read, and *.cmake modules not at all. tesla-ble's googletest kept the "v" of
its tag (v1.14.0). Shared reader from the suite (#481). Fixtures: the real
files (SOURCE.md in each).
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


def _by_name(b: Any) -> dict[str, dict[str, Any]]:
    return {c["name"]: c for c in b.components}


@pytest.mark.story(474)
def test_picotool_and_the_pico_examples_on_their_branches(tmp_path: Path,
                                                          bill: Any) -> None:
    comps = _by_name(bill(_copy("pico_sdk_2.1.1", tmp_path / "pico-sdk")))
    # FetchContent_Populate in tools/Findpicotool.cmake says more than the
    # find_package(picotool) of tools/CMakeLists.txt
    assert "version" not in comps["picotool"]
    assert props(comps["picotool"])["jochwacht:declared-range"] == "branch:develop"
    assert props(comps["doc-pico-examples"])["jochwacht:declared-range"] == "branch:master"
    # pioasm's ExternalProject builds the SDK's own source: it fetches nothing
    assert "jochwacht:declared-range" not in props(comps["pioasm"])


@pytest.mark.story(474)
def test_googletest_without_the_v(tmp_path: Path, bill: Any) -> None:
    comps = _by_name(bill(_copy("tesla_ble_67ec5c7", tmp_path / "tesla-ble")))
    assert comps["googletest"]["version"] == "1.14.0"
    assert comps["googletest"]["purl"] == "pkg:generic/googletest@1.14.0"


@pytest.mark.story(474)
def test_the_fetches_are_no_longer_named_as_missing(tmp_path: Path, bill: Any) -> None:
    b = bill(_copy("pico_sdk_2.1.1", tmp_path / "pico-sdk"))
    assert "FetchContent_Populate" not in b.output and "ExternalProject" not in b.output
