"""#500: Conan recipes are read statically, never executed.

Measured 05.12.2026: xtuml/masl 7a59e1f has 65 conanfile.py; until #500
none was read without --with-tools and Conan (#492 named them).
architecture/sqlite/conanfile.py requires "sqlite3/[>=3.48.0 <4]"; it was
not in the bill. Now the literals of every recipe are read from the syntax
tree; masl-conan/conanfile.py computes 2 requirements in Python, they are
named. Real cases: the masl clone and, as the counter-check, coz 63f83f4
(conanfile.txt only), both from the story workflow.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest
from storykit import props


def _tree(var: str) -> Path:
    where = os.environ.get(var, "")
    if not where or not (Path(where) / ".git").exists():
        pytest.fail(f"{var} must name the clone the story workflow prepares")
    return Path(where)


@pytest.mark.story(500)
def test_masl_recipes_give_their_literal_requirements(bill: Any) -> None:
    b = bill(_tree("JW_STORY_MASL"))
    c = {x["name"]: x for x in b.components if x["purl"].startswith("pkg:conan/")}
    sqlite3 = c["sqlite3"]
    assert "version" not in sqlite3
    assert (props(sqlite3)["jochwacht:declared-range"], sqlite3["scope"]) == \
        (">=3.48.0 <4", "required")
    gtest = c["gtest"]
    assert gtest["scope"] == "excluded"
    assert props(gtest)["jochwacht:not-shipped-reason"].startswith("conanfile.py test_requires")
    # what a recipe computes in Python is named, with its count
    assert "masl-conan/conanfile.py (2 requirement(s) computed in Python, not read)" in \
        " ".join(b.output.split())


@pytest.mark.story(500)
def test_coz_without_a_recipe_is_unchanged(bill: Any) -> None:
    b = bill(_tree("JW_STORY_COZ"))
    assert "sqlite3" in {x["name"] for x in b.components if x["purl"].startswith("pkg:conan/")}
    assert "conanfile.py" not in b.output
