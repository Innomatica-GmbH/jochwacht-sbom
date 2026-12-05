"""#472: a west ``import:`` is followed inside the scanned workspace.

Measured 05.12.2026 on zephyrproject-rtos/example-application 38a6d9b: its
west.yml imports zephyr (revision main) with name-allowlist cmsis_6,
hal_nordic, hal_stm32; the three modules were not in the bill. Fixture: a west
workspace with the real manifests of example-application and of zephyr main
51a759b (SOURCE.md). Shared reader from the suite (#483).
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX, props

WS = FIX / "zephyr_workspace_38a6d9b"


def _ws(tmp_path: Path) -> Path:
    shutil.copytree(WS, tmp_path / "ws", ignore=shutil.ignore_patterns("SOURCE.md"))
    return tmp_path / "ws"


@pytest.mark.story(472)
def test_the_chosen_modules_follow_zephyr_main(tmp_path: Path, bill: Any) -> None:
    b = bill(_ws(tmp_path))
    comps = {c["name"]: c for c in b.components}
    assert set(comps) == {"zephyr", "cmsis_6", "hal_nordic", "hal_stm32"}
    for name in comps:
        assert "version" not in comps[name]
        assert props(comps[name])["jochwacht:declared-range"] == "branch:main"
    assert comps["cmsis_6"]["purl"] == "pkg:github/zephyrproject-rtos/CMSIS_6"
    assert "west import" not in b.output
    assert ("Without a version: 4 of 4 component(s); 4 follow a branch (zephyr branch:main): "
            "no fixed version, what is built changes with the branch.") in b.output


@pytest.mark.story(472)
def test_a_pinned_zephyr_pins_its_modules(tmp_path: Path, bill: Any) -> None:
    ws = _ws(tmp_path)
    app = ws / "example-application" / "west.yml"
    app.write_text(app.read_text(encoding="utf-8").replace(
        "revision: main", "revision: 51a759b5ccba11d742bc6ca0f301dbf2eab6ef80"),
        encoding="utf-8")
    comps = {c["name"]: c for c in bill(ws).components}
    # only the chosen three come through the import, zephyr's other modules
    # (hal_nxp, mbedtls …) are not read on their own
    assert set(comps) == {"zephyr", "cmsis_6", "hal_nordic", "hal_stm32"}
    assert comps["hal_stm32"]["version"] == "ba344b95636b154092d139b9ce4640c629c3c05a"
    assert comps["hal_stm32"]["purl"] == ("pkg:github/zephyrproject-rtos/hal_stm32"
                                          "@ba344b95636b154092d139b9ce4640c629c3c05a")


@pytest.mark.story(472)
def test_scanning_only_the_application_says_why_not(tmp_path: Path, bill: Any) -> None:
    b = bill(_ws(tmp_path) / "example-application")
    assert [c["name"] for c in b.components] == ["zephyr"]
    assert ("west import zephyr: cmsis_6, hal_nordic, hal_stm32 in west.yml (not followed: "
            "the west workspace lies outside the scanned folder)") in b.last_line
