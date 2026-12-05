"""#492: Conan recipes that are not read are named.

Measured 05.12.2026 (ecosystem series): xtuml/masl 7a59e1f has 65
conanfile.py (61 within the scan depth); their requirements (sqlite3/[>=3.48.0
<4] in architecture/sqlite) were not in the bill and the run said nothing.
A recipe is Python: the conan-graph reader runs only with --with-tools and
Conan installed, and only on the recipe at the top. Since #500 the recipes
are read statically; what one computes in Python is named per recipe. Real cases: the masl
clone (JW_STORY_MASL) and, as the counter-check, plasma-umass/coz 63f83f4
with a conanfile.txt only (JW_STORY_COZ), both cloned by the story workflow.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest


def _tree(var: str) -> Path:
    where = os.environ.get(var, "")
    if not where or not (Path(where) / ".git").exists():
        pytest.fail(f"{var} must name the clone the story workflow prepares")
    return Path(where)


@pytest.mark.story(492)
def test_the_recipes_of_masl_are_named_as_not_read(bill: Any) -> None:
    b = bill(_tree("JW_STORY_MASL"))
    # since #500 the recipes are read statically; what one computes in
    # Python is named per recipe, with its count
    assert ("Bill incomplete: 1 file(s) not read or not understood, what they hold is "
            "not in the bill: masl-conan/conanfile.py (2 requirement(s) computed in "
            "Python, not read)") in " ".join(b.output.split())
    # what masl's all/conanfile.txt requires is still read
    assert "xtuml_sqlite" in {c["name"] for c in b.components}


@pytest.mark.story(492)
def test_a_project_with_conanfile_txt_only_gets_no_such_line(bill: Any) -> None:
    b = bill(_tree("JW_STORY_COZ"))
    assert "conanfile.py" not in b.output
    assert "libelfin" in {c["name"] for c in b.components}
