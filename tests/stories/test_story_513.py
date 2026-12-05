"""#513: a Gradle version catalog is declared, its use is not resolved.

Decided by the coordination 05.12.2026: build.gradle.kts is not read
(reading build scripts is suite depth, AGENTS.md); gradle.lockfile where
there is one, otherwise the entries of libs.versions.toml as "declared,
usage not resolved", visible with the reason jochwacht:not-resolved-reason.
Measured: okhttp 2b1068e has no lockfile, its catalog libraries (okio
among them, which okhttp ships) stood as optional without a word why.
Real cases: okhttp's catalog; solr's catalog with its lockfiles.
"""

from __future__ import annotations

import shutil
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX, props

REASON = "Gradle version catalog: declared, its use in the build scripts not read"


def _maven(comps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [c for c in comps if c.get("purl", "").startswith("pkg:maven/")]


@pytest.mark.story(513)
def test_okhttp_catalog_entries_say_why_they_are_optional(bill: Any) -> None:
    comps = _maven(bill(FIX / "okhttp_2b1068e").components)
    # 83 libraries; the BOM bc-jdk15to18-bom is a list of versions, no
    # dependency (as a Maven import, #505)
    assert len(comps) == 82
    for c in comps:
        assert c["scope"] == "optional", c["name"]
        assert props(c)["jochwacht:not-resolved-reason"] == REASON, c["name"]
    versions = {c["name"]: c.get("version", "") for c in comps}
    assert versions["com.squareup.okio/okio"] == "3.18.2"
    # the bouncycastle modules leave their version to the BOM: open
    assert versions["org.bouncycastle/bcprov-jdk15to18"] == ""


@pytest.mark.story(513)
def test_the_lockfile_decides_where_there_is_one(tmp_path: Path, bill: Any) -> None:
    root = tmp_path / "solr"
    shutil.copytree(FIX / "solr_5ee9d86", root)
    shutil.copytree(FIX / "solr_catalog_5ee9d86" / "gradle", root / "gradle")
    comps = _maven(bill(root).components)
    locked = [c for c in comps if c["scope"] in ("required", "excluded")]
    assert Counter(c["scope"] for c in locked) == Counter({"required": 335, "excluded": 115})
    assert not [c for c in locked if "jochwacht:not-resolved-reason" in props(c)]
    declared = [c for c in comps if c["scope"] == "optional"]
    assert declared and all(props(c)["jochwacht:not-resolved-reason"] == REASON
                            for c in declared)
