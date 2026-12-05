"""#512: cargo-fuzz's fuzz/ is test material.

Measured 05.12.2026 (ecosystem series 2): ripgrep 3e85c6c's fuzz/Cargo.lock
put 19 crates (libfuzzer-sys, arbitrary …) into the bill as shipped. "fuzz"
is a name of the one folder rule (#499): the whole name, below the project
root only. Real case: ripgrep's Cargo files (root, crates/, fuzz/) as a
fixture; counter-check: fuzz/ scanned as the project is its own product.
"""

from __future__ import annotations

import shutil
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX, props

RIPGREP = FIX / "ripgrep_3e85c6c"


def _cargo(comps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [c for c in comps if c.get("purl", "").startswith("pkg:cargo/")]


@pytest.mark.story(512)
def test_ripgrep_ships_nothing_of_its_fuzz_targets(bill: Any) -> None:
    comps = _cargo(bill(RIPGREP).components)
    assert Counter(c["scope"] for c in comps) == Counter({"required": 54, "excluded": 19})
    fuzz = {(c["name"], c["version"]) for c in comps
            if props(c).get("jochwacht:excluded-folder") == "fuzz"}
    assert len(fuzz) == 19
    assert {("libfuzzer-sys", "0.4.7"), ("arbitrary", "1.3.2")} <= fuzz


@pytest.mark.story(512)
def test_fuzz_scanned_as_the_project_is_not_excluded(tmp_path: Path, bill: Any) -> None:
    root = tmp_path / "fuzz"
    shutil.copytree(RIPGREP / "fuzz", root)
    comps = _cargo(bill(root).components)
    assert comps and not [c for c in comps if c["scope"] == "excluded"]
