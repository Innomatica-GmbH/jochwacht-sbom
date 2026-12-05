"""#491: what only devDependencies reach in a yarn.lock is excluded.

wallabag/wallabag 919b55a, yarn v1: yarn.lock marks nothing as dev, and
the collector did not join it with package.json: all 592 packages stood as
required. 547 are reached only from the 28 devDependencies (webpack
5.113.0); the 45 that the 20 dependencies reach ship. Ivan 05.12.2026: the
graph stays internal, the bill carries none.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

import pytest
from storykit import FIX


@pytest.mark.story(491)
def test_wallabags_development_packages_are_excluded(bill: Any) -> None:
    run = bill(FIX / "wallabag_yarn_919b55a")
    assert run.exit_code == 0, run.output
    npm = [c for c in run.components if c.get("purl", "").startswith("pkg:npm/")]
    assert Counter(c.get("scope") for c in npm) == {"excluded": 547, "required": 45}
    scope = {(c["name"], c.get("version")): c.get("scope") for c in npm}
    assert scope[("webpack", "5.113.0")] == "excluded"
    assert scope[("jquery", "3.7.1")] == "required"
    assert scope[("highlight.js", "11.12.0")] == "required"
    (webpack,) = [c for c in npm if c["name"] == "webpack"]
    props = {p["name"]: p["value"] for p in webpack["properties"]}
    assert props["jochwacht:not-shipped-reason"] == (
        "yarn.lock: reached only from devDependencies of package.json, not shipped")
    assert "dependencies" not in run.doc     # no graph in the bill
