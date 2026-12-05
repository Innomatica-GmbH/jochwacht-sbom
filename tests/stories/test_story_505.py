"""#505: the Maven <scope> decides.

Measured 05.12.2026 (ecosystem series 2): neither pom reader read the scope.
commons-lang 6586fbf has seven dependencies, all <scope>test</scope>; the
bill had four required and three optional, none excluded (the library has
no runtime dependency). guava's test libraries (junit in guava-tests,
truth, mockito …) and gwt (provided) were optional. Real cases: the
pom.xml of commons-lang and an excerpt of guava d99e36d (root pom and the
modules guava, guava-tests, guava-testlib, guava-gwt, futures), okhttp's
maven-tests/pom.xml and dcm4che's (#430) as fixtures; both pom readers
(scan_pom_xml and the pipeline's) say the scope.
"""

from __future__ import annotations

from typing import Any

import pytest
from storykit import FIX, props

TEST = "pom.xml scope test: needed for tests only, not shipped"
PROVIDED = "pom.xml scope provided: supplied by the runtime environment, not shipped"


def _maven(comps: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {c["name"]: c for c in comps if c.get("purl", "").startswith("pkg:maven/")}


@pytest.mark.story(505)
def test_commons_lang_ships_none_of_its_test_dependencies(bill: Any) -> None:
    c = _maven(bill(FIX / "commons_lang_6586fbf").components)
    assert set(c) == {
        "org.junit.jupiter/junit-jupiter", "org.junit-pioneer/junit-pioneer",
        "org.easymock/easymock", "org.mockito/mockito-inline",
        "org.apache.commons/commons-text",   # same group, another project
        "org.openjdk.jmh/jmh-core", "org.openjdk.jmh/jmh-generator-annprocess",
    }
    for name, comp in c.items():
        assert comp["scope"] == "excluded", name
        assert props(comp)["jochwacht:not-shipped-reason"] == TEST, name
    assert c["org.apache.commons/commons-text"]["version"] == "1.15.0"   # its property


@pytest.mark.story(505)
def test_guava_ships_its_compile_dependencies_only(bill: Any) -> None:
    c = _maven(bill(FIX / "guava_d99e36d").components)
    for name in ("org.jspecify/jspecify", "com.google.errorprone/error_prone_annotations",
                 "com.google.j2objc/j2objc-annotations",
                 "junit/junit"):            # guava-testlib needs it at compile time
        assert c[name]["scope"] == "required", name
    for name in ("com.google.truth/truth", "org.mockito/mockito-core",
                 "com.google.jimfs/jimfs", "com.google.caliper/caliper"):
        assert props(c[name])["jochwacht:not-shipped-reason"] == TEST, name
    for name in ("org.gwtproject/gwt-dev", "org.gwtproject/gwt-user"):
        assert props(c[name])["jochwacht:not-shipped-reason"] == PROVIDED, name
    assert props(c["org.ow2.asm/asm"])["jochwacht:not-shipped-reason"] == \
        "pom.xml plugin dependency: a tool to build with, not shipped"
    # guava's own modules (guava-tests uses guava and guava-testlib) are no components
    assert not [n for n in c if n.startswith("com.google.guava/")]


@pytest.mark.story(505)
def test_okhttp_maven_tests_junit_is_a_test_dependency(bill: Any) -> None:
    c = _maven(bill(FIX / "okhttp_maven_tests_2b1068e").components)
    assert c["junit/junit"]["version"] == "4.13.2"
    assert c["junit/junit"]["scope"] == "excluded"
    assert props(c["junit/junit"])["jochwacht:not-shipped-reason"] == TEST


@pytest.mark.story(505)
def test_the_pipeline_reader_says_the_scope_too(bill: Any) -> None:
    # dcm4che-test-data is an own module (scan_pom_xml leaves it out) at test
    # scope; the pipeline's reader lists it, now excluded
    c = _maven(bill(FIX / "dcm4che_dd6f352").components)
    assert props(c["org.dcm4che/dcm4che-test-data"])["jochwacht:detected-by"] == "xml-pom"
    assert props(c["org.dcm4che/dcm4che-test-data"])["jochwacht:not-shipped-reason"] == TEST
    assert c["org.dcm4che/dcm4che-dict"]["scope"] == "optional"     # compile, own module
