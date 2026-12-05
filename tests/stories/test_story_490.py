"""#490: pnpm lockfiles mark what only development needs.

Measured 05.12.2026 (ecosystem series): pnpm-lock.yaml gave no scope at
all. vite c126c33 has 738 packages only its devDependencies reach (through
importers and snapshots), the bill listed them required; excalidraw 4372494
all 824. Lockfile 6 (vite 627159d, August 2023) was read as lockfile 5:
314 of 1268 packages, scoped ones with a wrong name ("@algolia" with the
version "autocomplete-core@1.9.3(…)"), unscoped ones not at all. A workspace
package in test or example material (excalidraw examples/with-nextjs) ships
nothing, by the one folder rule.
Real cases: the three clones the story workflow prepares (JW_STORY_VITE,
JW_STORY_VITE_V6, JW_STORY_EXCALIDRAW).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest


def _tree(var: str) -> Path:
    where = os.environ.get(var, "")
    if not where or not (Path(where) / "pnpm-lock.yaml").is_file():
        pytest.fail(f"{var} must name the clone the story workflow prepares")
    return Path(where)


def _scopes(comps: list[dict[str, Any]]) -> dict[tuple[str, str], str]:
    return {(c["name"], c.get("version", "")): c["scope"] for c in comps
            if c.get("purl", "").startswith("pkg:npm/")}


@pytest.mark.story(490)
def test_vite_lockfile_9_marks_its_development_packages(bill: Any) -> None:
    s = _scopes(bill(_tree("JW_STORY_VITE")).components)
    assert s[("rollup", "4.64.9")] == "excluded"          # devDependency of vite
    assert s[("@adobe/css-tools", "4.3.3")] == "excluded"
    assert s[("postcss", "8.5.34")] == "required"
    # an alias the shipped part uses ("debug": "obug@1.0.2") stays shipped
    assert (s[("obug", "1.0.2")], s[("obug", "3.0.0")]) == ("required", "excluded")
    assert sum(1 for v in s.values() if v == "excluded") >= 738


@pytest.mark.story(490)
def test_excalidraw_examples_ship_nothing(bill: Any) -> None:
    s = _scopes(bill(_tree("JW_STORY_EXCALIDRAW")).components)
    assert s[("next", "14.1.4")] == "excluded"            # only examples/with-nextjs
    assert s[("@babel/eslint-parser", "7.26.8")] == "excluded"
    # shipped by packages/excalidraw (roughjs, checked here before #499, was
    # shipped only by dev-docs; excalidraw keeps it for a parity test)
    assert s[("@braintree/sanitize-url", "6.0.2")] == "required"


@pytest.mark.story(490)
def test_vite_lockfile_6_is_read_whole_with_its_dev_marks(bill: Any) -> None:
    comps = bill(_tree("JW_STORY_VITE_V6")).components
    s = _scopes(comps)
    assert "@algolia" not in {c["name"] for c in comps}
    assert s[("@algolia/autocomplete-core", "1.9.3")] == "excluded"
    assert s[("lodash", "4.17.21")] == "required"
    assert (s[("vitest", "0.34.1")], s[("rollup", "3.28.0")]) == ("excluded", "required")
    # every package the lockfile marks dev (and no shipped variant of it) is
    # excluded: 771 (more are, since #499 playground/ is example material)
    import yaml

    from jochwacht_sbom.sbom.scanner import _pnpm_name_version

    text = (_tree("JW_STORY_VITE_V6") / "pnpm-lock.yaml").read_text(encoding="utf-8")
    lock = yaml.safe_load(text)
    marks: dict[tuple[str, str], bool] = {}
    for key, entry in lock["packages"].items():
        nv = _pnpm_name_version(key)
        marks[nv] = marks.get(nv, True) and entry.get("dev") is True
    dev = {nv for nv, only_dev in marks.items() if only_dev}
    assert len(dev) == 771
    assert all(s[nv] == "excluded" for nv in dev)
