"""#509: properties and managed versions of the local parent pom.

Measured 05.12.2026 (ecosystem series 2): guava's modules name their
versions as ${junit.version} … and take jspecify, error_prone_annotations
and j2objc-annotations from the dependencyManagement of the root pom.xml;
the bill had none of these versions. Only a parent in the project is read
(relativePath, ../pom.xml by default), none is fetched: commons-lang's
parent commons-parent comes from a repository, its versions stay open.
Real cases: the fixtures of #505 (guava d99e36d excerpt, commons-lang).
"""

from __future__ import annotations

from typing import Any

import pytest
from storykit import FIX


def _versions(comps: list[dict[str, Any]]) -> dict[str, str]:
    return {c["name"]: c.get("version", "") for c in comps
            if c.get("purl", "").startswith("pkg:maven/")}


@pytest.mark.story(509)
def test_guava_takes_its_versions_from_the_root_pom(bill: Any) -> None:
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


@pytest.mark.story(509)
def test_a_parent_from_a_repository_is_not_fetched(bill: Any) -> None:
    v = _versions(bill(FIX / "commons_lang_6586fbf").components)
    assert v["org.junit.jupiter/junit-jupiter"] == ""     # managed by commons-parent
    assert v["org.easymock/easymock"] == "5.7.0"          # its own literal
