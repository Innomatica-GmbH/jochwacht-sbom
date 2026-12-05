"""#506: poetry.lock groups decide.

Measured 05.12.2026 (ecosystem series 2): the reader took every package of
poetry.lock as shipped. poetry 3cc663a (lock of Poetry 2.5.1): 24 of its 77
packages stand only in the groups test, typing, dev or github-actions,
all were required. Real case: poetry's pyproject.toml and poetry.lock as a
fixture.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

import pytest
from storykit import FIX, props


@pytest.mark.story(506)
def test_poetry_ships_its_main_group(bill: Any) -> None:
    c = {(x["name"], x["version"]): x for x in bill(FIX / "poetry_3cc663a").components
         if x.get("purl", "").startswith("pkg:pypi/")}
    assert Counter(x["scope"] for x in c.values()) == Counter({"required": 53, "excluded": 24})
    assert c[("cleo", "2.1.0")]["scope"] == "required"
    assert c[("requests", "2.34.2")]["scope"] == "required"       # main and test
    assert props(c[("mypy", "2.4.1")])["jochwacht:not-shipped-reason"] == \
        "poetry.lock group typing: development only, not shipped"
    assert props(c[("pytest", "9.2.0")])["jochwacht:not-shipped-reason"] == \
        "poetry.lock group github-actions, test: development only, not shipped"
