"""#430: a folder named "tests" ABOVE the scanned project is no test material.

Measured 04.12.2026: the whole dcm4che dd6f352 tree under a folder "tests"
gave 102 excluded components instead of 102 optional (21 required) as in its
plain location; the pipeline judged by the parts of the absolute path. Fixture:
the real POMs of dcm4che (tests/fixtures/dcm4che_dd6f352, SOURCE.md).
"""

from __future__ import annotations

import shutil
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX

DCM4CHE = FIX / "dcm4che_dd6f352"


def _scopes(b: Any) -> Counter[str]:
    return Counter(c.get("scope", "required") for c in b.components)


@pytest.mark.story(430)
def test_dcm4che_below_a_tests_folder_is_judged_as_in_its_plain_place(
        tmp_path: Path, bill: Any) -> None:
    plain, below = tmp_path / "app", tmp_path / "tests" / "app"
    for where in (plain, below):
        shutil.copytree(DCM4CHE, where, ignore=shutil.ignore_patterns("SOURCE.md"))
    scopes = _scopes(bill(below))
    assert scopes == _scopes(bill(plain))
    # the excerpt of the fixture: 3 required, 2 optional, 1 excluded (#505:
    # commons-cli is a compile dependency of dcm4che-tool, required with its
    # version open; dcm4che-test-data an own module at test scope; the two
    # optional are dcm4che's own modules at compile scope)
    assert scopes == Counter({"optional": 2, "required": 3, "excluded": 1})


@pytest.mark.story(430)
def test_examples_inside_the_project_stay_excluded(tmp_path: Path, bill: Any) -> None:
    root = tmp_path / "tests" / "app"
    shutil.copytree(DCM4CHE / "dcm4che-core", root / "dcm4che-core")
    shutil.copytree(DCM4CHE / "dcm4che-tool", root / "examples" / "dcm4che-tool")
    comps = {c["name"]: c.get("scope", "required") for c in bill(root).components}
    assert comps["commons-cli/commons-cli"] == "excluded"       # examples/…/pom.xml
    assert comps["org.dcm4che/dcm4che-dict"] == "optional"


@pytest.mark.story(430)
def test_a_tests_folder_inside_the_project_stays_excluded(tmp_path: Path, bill: Any) -> None:
    # the ticket's counter-check: <project>/tests/pom.xml
    root = tmp_path / "tests" / "app"
    shutil.copytree(DCM4CHE / "dcm4che-core", root / "dcm4che-core")
    shutil.copytree(DCM4CHE / "dcm4che-tool", root / "tests")
    comps = {c["name"]: c.get("scope", "required") for c in bill(root).components}
    assert comps["commons-cli/commons-cli"] == "excluded"       # tests/pom.xml
    assert comps["org.dcm4che/dcm4che-dict"] == "optional"
