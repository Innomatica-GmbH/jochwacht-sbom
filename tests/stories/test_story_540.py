"""#540: a git submodule goes through the one folder rule by its own path.

The regression run of 05.12.2026 (0.22.0 against main, 138 real projects)
found every one of 71 submodules required: the folder rule judged the
folder of `.gitmodules`, not the submodule's path. pypa/pipenv 98a1886
keeps eight submodules as test material (tests/test_artifacts/git/*,
tests/pypi), square/okhttp 2b1068e one as test data
(okhttp-hpacktests/src/test/resources/hpack-test-case). They are excluded
now, the deciding folder in jochwacht:excluded-folder. A2 of the same day:
.github is CI configuration (superset f2f9f6b, its own reason), vcpkg as a
submodule a tool to build with, by its repository URL only (alien).
"""

from __future__ import annotations

from typing import Any

import pytest
from storykit import FIX


def _submodules(run: Any) -> dict[str, tuple[str, str]]:
    out = {}
    for c in run.components:
        props = {p["name"]: p["value"] for p in c.get("properties", [])}
        if "jochwacht:git-submodule-path" in props:
            out[props["jochwacht:git-submodule-path"]] = (
                c.get("scope", "required"), props.get("jochwacht:excluded-folder", ""))
    return out


@pytest.mark.story(540)
def test_pipenvs_test_submodules_are_excluded(bill: Any) -> None:
    run = bill(FIX / "pipenv_gitmodules_98a1886")
    assert run.exit_code == 0, run.output
    subs = _submodules(run)
    assert len(subs) == 8
    assert {path.split("/")[0] for path in subs} == {"tests"}
    assert set(subs.values()) == {("excluded", "tests")}


@pytest.mark.story(540)
def test_okhttps_test_data_submodule_is_excluded(bill: Any) -> None:
    run = bill(FIX / "okhttp_gitmodules_2b1068e")
    assert run.exit_code == 0, run.output
    assert _submodules(run) == {
        "okhttp-hpacktests/src/test/resources/hpack-test-case":
            ("excluded", "okhttp-hpacktests/src/test")}


@pytest.mark.story(540)
def test_supersets_github_actions_are_ci_configuration(bill: Any) -> None:
    # coordination 05.12.2026 (A2): .github in the one folder list, its own reason
    run = bill(FIX / "superset_gitmodules_f2f9f6b")
    assert run.exit_code == 0, run.output
    assert _submodules(run) == {
        f".github/actions/{name}": ("excluded", ".github")
        for name in ("pr-lint-action", "cached-dependencies",
                     "github-action-push-to-another-repository")}
    reasons = {p["value"] for c in run.components for p in c["properties"]
               if p["name"] == "jochwacht:not-shipped-reason"}
    assert reasons == {"CI configuration of the repository (.github): run by the CI "
                       "service, not shipped"}


@pytest.mark.story(540)
def test_vcpkg_as_a_submodule_is_a_tool_by_its_repository_url(bill: Any) -> None:
    run = bill(FIX / "alien_gitmodules_dfd3ba5")
    assert run.exit_code == 0, run.output
    (comp,) = run.components
    props = {p["name"]: p["value"] for p in comp["properties"]}
    assert comp["scope"] == "excluded"
    assert props["jochwacht:not-shipped-reason"] == (
        "package manager vcpkg as a git submodule: a tool to build with, not shipped")
