"""#494: a copied library carries a scope, by the one folder rule.

Measured 05.12.2026 (ecosystem series): plasma-umass/coz 63f83f4 has the
sqlite amalgamation 3.8.8.2 copied into benchmarks/sqlite. The bill listed
it without any scope, while the Cargo crates of the same benchmarks/ folder
were excluded; the plain amalgamation (sqlite.org 3.46.1) had no scope either.
Real cases: the whole coz clone (JW_STORY_COZ) and the amalgamation
(JW_STORY_SQLITE), both prepared by the story workflow.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Any

import pytest
from storykit import props


def _tree(var: str) -> Path:
    where = os.environ.get(var, "")
    if not where or not Path(where).is_dir():
        pytest.fail(f"{var} must name the folder the story workflow prepares")
    return Path(where)


@pytest.mark.story(494)
def test_the_copy_in_benchmarks_is_excluded_like_its_neighbours(bill: Any) -> None:
    comps = bill(_tree("JW_STORY_COZ")).components
    sqlite = next(c for c in comps if c["name"] == "sqlite")
    assert (sqlite["version"], sqlite["scope"]) == ("3.8.8.2", "excluded")
    assert props(sqlite)["jochwacht:excluded-folder"] == "benchmarks"
    # the crates of the same folder say the same folder
    cargo = [c for c in comps if c.get("purl", "").startswith("pkg:cargo/")]
    assert cargo and {props(c)["jochwacht:excluded-folder"] for c in cargo} == {"benchmarks"}


@pytest.mark.story(494)
def test_a_copy_outside_test_material_is_required(bill: Any, tmp_path: Path) -> None:
    # the amalgamation copied into a product's vendor/ folder, as #476 does
    proj = tmp_path / "fw"
    (proj / "vendor" / "sqlite").mkdir(parents=True)
    for name in ("sqlite3.c", "sqlite3.h"):
        shutil.copy(_tree("JW_STORY_SQLITE") / name, proj / "vendor" / "sqlite")
    comps = bill(proj).components
    assert [(c["name"], c["version"], c["scope"]) for c in comps] == \
        [("sqlite", "3.46.1", "required")]
