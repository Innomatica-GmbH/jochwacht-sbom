"""#507: Pipfile.lock "develop" ships nothing.

Measured 05.12.2026 (ecosystem series 2): the reader took "default" and
"develop" alike. pipenv 98a1886: 77 of its 85 packages stand only in
"develop" (sphinx, pytest, invoke …), all were required. Real case: pipenv's
Pipfile and Pipfile.lock as a fixture.
"""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

import pytest
from storykit import FIX, props

PIPENV = FIX / "pipenv_98a1886"
REASON = "Pipfile.lock develop: development only, not shipped"


@pytest.mark.story(507)
def test_pipenv_ships_its_default_section_only(bill: Any) -> None:
    lock = json.loads((PIPENV / "Pipfile.lock").read_text(encoding="utf-8"))
    comps = {c["name"].lower(): c for c in bill(PIPENV).components
             if c.get("purl", "").startswith("pkg:pypi/")}
    assert Counter(c["scope"] for c in comps.values()) == Counter(
        {"excluded": 77, "required": 8})
    for name in lock["default"]:              # also in develop: virtualenv …
        assert comps[name.lower()]["scope"] == "required", name
    for name in ("sphinx", "pytest", "invoke"):
        assert comps[name]["scope"] == "excluded"
        assert props(comps[name])["jochwacht:not-shipped-reason"] == REASON
