"""#487: a project root whose own name matches an exclusion pattern is no
test or example material.

Measured 05.12.2026 (#472): the west workspace of
zephyrproject-rtos/example-application put all 4 modules to scope=excluded,
"from test/example directories": the manifest repository is called
example-application. Only folders BELOW the nearest project root count: the
scanned folder and, in a west workspace, the manifest repository. The line
names the folder that decided it. Fixtures: the workspace of #472 and the
real dcm4che POMs (SOURCE.md in each).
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


@pytest.mark.story(487)
def test_the_modules_of_the_example_application_workspace_are_required(
        tmp_path: Path, bill: Any) -> None:
    b = bill(_copy("zephyr_workspace_38a6d9b", tmp_path / "ws"))
    assert {c["name"]: c["scope"] for c in b.components} == {
        "zephyr": "required", "cmsis_6": "required", "hal_nordic": "required",
        "hal_stm32": "required"}
    assert "test/example" not in b.output


@pytest.mark.story(487)
def test_a_project_folder_called_test_app(tmp_path: Path, bill: Any) -> None:
    plain = bill(_copy("dcm4che_dd6f352", tmp_path / "app"))
    named = bill(_copy("dcm4che_dd6f352", tmp_path / "test-app"))
    assert [c["scope"] for c in named.components] == [c["scope"] for c in plain.components]
    # nothing for the folder's name; the one excluded is dcm4che-test-data,
    # an own module at <scope>test</scope> (#505)
    assert [c["name"] for c in named.components if c["scope"] == "excluded"] == \
        ["org.dcm4che/dcm4che-test-data"]
    assert not [c for c in named.components if "jochwacht:excluded-folder" in props(c)]


@pytest.mark.story(487)
def test_examples_inside_the_project_stay_excluded_and_are_named(tmp_path: Path,
                                                                 bill: Any) -> None:
    root = tmp_path / "test-app"
    shutil.copytree(FIX / "dcm4che_dd6f352" / "dcm4che-core", root / "dcm4che-core")
    shutil.copytree(FIX / "dcm4che_dd6f352" / "dcm4che-tool", root / "examples" / "foo")
    b = bill(root)
    comps = {c["name"]: c for c in b.components}
    assert comps["commons-cli/commons-cli"]["scope"] == "excluded"
    assert props(comps["commons-cli/commons-cli"])["jochwacht:excluded-folder"] == "examples"
    assert comps["org.dcm4che/dcm4che-dict"]["scope"] == "optional"
    assert "component(s) from test/example directories (examples) or dev tooling" in b.output
