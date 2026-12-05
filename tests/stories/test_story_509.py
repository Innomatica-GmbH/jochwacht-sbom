"""#509: properties and managed versions of the local parent pom.

Measured 05.12.2026 (ecosystem series 2): guava's modules name their
versions as ${junit.version} … and take jspecify, error_prone_annotations
and j2objc-annotations from the dependencyManagement of the root pom.xml;
the bill had none of these versions. A parent is read only inside the
scanned folder (relativePath, ../pom.xml by default; coordination
05.12.2026: never above it), none is fetched. A parent not read is named
in the run, and what it would set stays open with
jochwacht:not-resolved-reason. Real cases: the fixtures of #505 (guava
d99e36d excerpt, commons-lang).
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX


def _versions(comps: list[dict[str, Any]]) -> dict[str, str]:
    return {c["name"]: c.get("version", "") for c in comps
            if c.get("purl", "").startswith("pkg:maven/")}


@pytest.mark.story(509)
def test_guava_takes_its_versions_from_the_root_pom(bill: Any) -> None:
    # counter-check: all of guava scanned, its root pom inside: all resolved
    v = _versions(bill(FIX / "guava_d99e36d").components)
    assert {k: v[k] for k in ("org.jspecify/jspecify", "com.google.errorprone/"
                              "error_prone_annotations", "com.google.j2objc/j2objc-annotations",
                              "junit/junit", "com.google.truth/truth",
                              "org.mockito/mockito-core", "org.gwtproject/gwt-user")} == {
        "org.jspecify/jspecify": "1.0.1",
        "com.google.errorprone/error_prone_annotations": "2.52.0",
        "com.google.j2objc/j2objc-annotations": "3.1",
        "junit/junit": "4.13.2", "com.google.truth/truth": "1.4.5",
        "org.mockito/mockito-core": "4.11.0", "org.gwtproject/gwt-user": "2.13.1",
    }
    assert all(v.values())


OUTSIDE = "parent pom outside the scanned folder"


def _reasons(comps: list[dict[str, Any]]) -> dict[str, str]:
    return {c["name"]: next((p["value"] for p in c.get("properties", [])
                             if p["name"] == "jochwacht:not-resolved-reason"), "")
            for c in comps if c.get("purl", "").startswith("pkg:maven/")}


@pytest.mark.story(509)
def test_a_guava_module_scanned_alone_reads_nothing_above(tmp_path: Path, bill: Any) -> None:
    # the module in its real place, the root pom above the scanned folder
    root = tmp_path / "guava"
    shutil.copytree(FIX / "guava_d99e36d", root)
    b = bill(root / "guava-tests")
    v, why = _versions(b.components), _reasons(b.components)
    parent = "com.google.guava:guava-parent:999.0.0-HEAD-jre-SNAPSHOT"
    for name in ("junit/junit", "com.google.truth/truth", "org.jspecify/jspecify"):
        assert v[name] == "", name
        assert why[name] == f"{parent} ({OUTSIDE})", name
    assert f"Maven: parent {parent} ({OUTSIDE}) not read" in " ".join(b.output.split())


@pytest.mark.story(509)
def test_commons_parent_is_named_not_fetched(bill: Any) -> None:
    b = bill(FIX / "commons_lang_6586fbf")
    v, why = _versions(b.components), _reasons(b.components)
    assert v["org.junit.jupiter/junit-jupiter"] == ""     # managed by commons-parent
    assert why["org.junit.jupiter/junit-jupiter"] == \
        f"org.apache.commons:commons-parent:107 ({OUTSIDE})"
    assert v["org.easymock/easymock"] == "5.7.0"          # its own literal
    assert why["org.easymock/easymock"] == ""
    assert "Maven: parent org.apache.commons:commons-parent:107" in " ".join(b.output.split())
