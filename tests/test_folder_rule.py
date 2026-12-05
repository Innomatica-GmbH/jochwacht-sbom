"""The one folder rule (#487, #494, #495, #499): which folder names make
material test, example or docs material — whole names, below the project
root only, visible as jochwacht:excluded-folder."""

from __future__ import annotations

from pathlib import Path

import pytest

from jochwacht_sbom.sbom.scanner import _TEST_SCOPE_DIRS, is_test_material_part, material_folder

#: Every name of the list; a change of the list must change this test.
NAMES = {
    "tests", "test", "test-apps", "examples", "example", "minimal-examples",
    "fixtures", "samples", "benchmarks", "docs", "contrib",
    "doc", "dev-docs", "website", "__tests__", "test_package", "playground",  # #499
    "fuzz",                                                                    # #512
    ".github",                                                                 # #540
}


def test_the_list_is_this_list() -> None:
    assert set(_TEST_SCOPE_DIRS) == NAMES


@pytest.mark.parametrize("name", sorted(NAMES) + ["test-server", "minimal-examples-lowlevel"])
def test_material(name: str) -> None:
    assert is_test_material_part(name)


@pytest.mark.parametrize("name", ["test_utils", "test_helpers", "src", "packages",
                                  "documentation-tools", "web", "playgrounds", "lib",
                                  "fuzzing", "fuzzer"])
def test_no_material(name: str) -> None:
    # #499: exactly test_package, no test_* family; whole names only
    assert not is_test_material_part(name)


def test_a_project_named_playground_is_not_material(tmp_path: Path) -> None:
    # the scanned folder's own name never counts, only what lies below it
    root = tmp_path / "playground"
    (root / "src").mkdir(parents=True)
    (root / "__tests__").mkdir()
    assert material_folder(root / "src", root, (root,)) == ""
    assert material_folder(root / "__tests__", root, (root,)) == "__tests__"


def test_github_carries_its_own_reason() -> None:
    # #540: CI configuration, not test material; the folder rule's other
    # names carry none (the folder says it)
    from jochwacht_sbom.sbom.scanner import GITHUB_FOLDER_REASON, material_reason

    assert material_reason(".github") == GITHUB_FOLDER_REASON
    assert material_reason("tools/.github") == GITHUB_FOLDER_REASON
    assert material_reason("tests") == "" and material_reason("github") == ""
