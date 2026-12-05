"""#495: a lockfile inside test material ships nothing.

Measured 05.12.2026 (ecosystem series): matomo 0a36ed9 has
tests/lib/screenshot-testing/package-lock.json. Its 199 packages of its own
were listed required or optional (the lockfile's scope won over the folder),
and 123 development packages of the root lockfile were lifted to required
("ship in one place and are dev or test material in another"). The folder
decides now, by the one rule. Real case: the matomo clone of the story
workflow (JW_STORY_MATOMO).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest
from storykit import props


def _tree() -> Path:
    where = os.environ.get("JW_STORY_MATOMO", "")
    if not where or not (Path(where) / ".git").exists():
        pytest.fail("JW_STORY_MATOMO must name the clone the story workflow prepares")
    return Path(where)


@pytest.mark.story(495)
def test_the_screenshot_testing_lockfile_ships_nothing(bill: Any) -> None:
    b = bill(_tree())
    comps = {(c["name"], c.get("version", "")): c for c in b.components}
    only_there = comps[("agent-base", "6.0.2")]
    assert only_there["scope"] == "excluded"
    assert props(only_there)["jochwacht:excluded-folder"] == "tests"
    # development packages of the root are no longer lifted to shipped
    assert comps[("isexe", "2.0.0")]["scope"] == "excluded"
    assert "ship in one place" not in b.output


@pytest.mark.story(495)
def test_what_ships_is_what_the_root_lockfiles_ship(bill: Any) -> None:
    root = _tree()
    lock = json.loads((root / "package-lock.json").read_text(encoding="utf-8"))
    shipped = {(e.get("name") or k.rsplit("node_modules/", 1)[1], e["version"])
               for k, e in lock["packages"].items()
               if "node_modules/" in k and "version" in e
               and not (e.get("dev") or e.get("devOptional"))}
    composer = {p["name"] for p in json.loads(
        (root / "composer.lock").read_text(encoding="utf-8"))["packages"]}
    req = [c for c in bill(root).components if c["scope"] == "required"]
    assert {(c["name"], c.get("version", "")) for c in req
            if c["purl"].startswith("pkg:npm/")} == shipped          # 49
    assert {c["name"] for c in req if c["purl"].startswith("pkg:composer/")} == composer
    assert ("@materializecss/materialize", "1.2.2") in shipped
