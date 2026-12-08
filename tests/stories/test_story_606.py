"""#606: several repositories make one bill.

paho.mqtt.cpp builds on paho.mqtt.c: one product from two repositories,
each at its own release tag (the story workflow clones v1.3.14 and v1.5.2
and checks their commits). Way B of the coordination (07.12.2026): the
repositories are parts of the product in metadata.component.components with
tag, commit and origin; the product's version is --release; the components
stay flat in components, each with jochwacht:repo and its repository's tag
and commit; components holds no repository. Without --release the run ends
with a sentence and writes no bill.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest
from storykit import props, valid_cyclonedx

C_COMMIT = "2150ba29d9df24ad1733c460eb099f292af84ee5"
CPP_COMMIT = "165476b1dc248b3f4480f05646086326e1d7d82e"


def _tree(var: str) -> Path:
    where = os.environ.get(var, "")
    if not where or not (Path(where) / ".git").is_dir():
        pytest.fail(f"{var} must name the clone the story workflow prepares")
    return Path(where)


def _key(comp: dict[str, Any]) -> tuple[str, str, str]:
    return comp["name"], comp.get("version", ""), comp.get("purl", "")


@pytest.mark.story(606)
def test_two_repositories_make_one_bill(bill: Any) -> None:
    c, cpp = _tree("JW_STORY_PAHO_C_TAG"), _tree("JW_STORY_PAHO_CPP_TAG")
    run = bill(c, str(cpp), "--release", "1.5.2")
    assert run.exit_code == 0, run.output
    valid_cyclonedx(run.doc)
    product = run.doc["metadata"]["component"]
    assert product["version"] == "1.5.2"
    parts = {p["name"]: p for p in product["components"]}
    assert {n: p["version"] for n, p in parts.items()} == {
        "paho.mqtt.c": "v1.3.14", "paho.mqtt.cpp": "v1.5.2"}
    assert props(parts["paho.mqtt.c"])["jochwacht:repo-commit"] == C_COMMIT
    assert props(parts["paho.mqtt.cpp"])["jochwacht:repo-commit"] == CPP_COMMIT
    assert parts["paho.mqtt.cpp"]["externalReferences"] == [
        {"type": "vcs", "url": "https://github.com/eclipse-paho/paho.mqtt.cpp.git"}]
    assert "One bill for 2 repositories: paho.mqtt.c (v1.3.14), paho.mqtt.cpp (v1.5.2)" \
        in run.output

    # flat, each naming its repository; no repository among the components
    for comp in run.components:
        mark = props(comp)
        assert mark["jochwacht:repo"] in parts
        assert mark["jochwacht:repo-commit"] == (
            C_COMMIT if mark["jochwacht:repo"] == "paho.mqtt.c" else CPP_COMMIT)
        assert "components" not in comp
        assert not comp.get("bom-ref", "").startswith("jochwacht-repo:")
    # the same components as the two single bills together
    single = [bill(c), bill(cpp)]
    assert sorted(_key(x) for x in run.components) == sorted(
        _key(x) for one in single for x in one.components)


@pytest.mark.story(606)
def test_without_release_no_bill(bill: Any) -> None:
    run = bill(_tree("JW_STORY_PAHO_C_TAG"), str(_tree("JW_STORY_PAHO_CPP_TAG")),
               env={"JOCHWACHT_RELEASE": "", "JOCHWACHT_VERSION": "", "JOCHWACHT_BRANCH": ""})
    assert run.exit_code == 1
    assert run.doc == {}
    assert "Several repositories make one product version: name it with --release" \
        in run.output
    assert "No bill was written." in run.output
