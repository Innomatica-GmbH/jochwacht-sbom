"""#497: vcpkg features are read.

Measured 05.12.2026 (ecosystem series): vowpal_wabbit 00196b3 needs gtest
for its feature "tests" and boost-math for "lda"; neither was in the bill,
flatbuffers and benchmark only through CMake. A feature not on by default
is built only when asked for: its dependencies are optional, with the
feature as the condition. Real cases: the vcpkg.json of vowpal_wabbit and
of TileDB 5320bc2 (seven features) as fixtures.
"""

from __future__ import annotations

from typing import Any

import pytest
from storykit import FIX, props


def _vcpkg(comps: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {c["name"]: c for c in comps if c.get("purl", "").startswith("pkg:vcpkg/")}


@pytest.mark.story(497)
def test_vowpal_wabbit_feature_dependencies_are_optional(bill: Any) -> None:
    c = _vcpkg(bill(FIX / "vowpal_wabbit_00196b3").components)
    for name, feature in (("gtest", "tests"), ("boost-math", "lda"),
                          ("flatbuffers", "flatbuffers"), ("benchmark", "benchmarks")):
        assert c[name]["scope"] == "optional", name
        assert props(c[name])["jochwacht:condition"] == f"vcpkg.json: feature {feature}"
    assert c["fmt"]["scope"] == "required"            # a direct dependency


@pytest.mark.story(497)
def test_tiledb_seven_features(bill: Any) -> None:
    c = _vcpkg(bill(FIX / "tiledb_5320bc2").components)
    featured = {n: props(x)["jochwacht:condition"] for n, x in c.items()
                if "jochwacht:condition" in props(x)}
    assert len(featured) == 12
    assert featured["aws-sdk-cpp"] == "vcpkg.json: feature s3"
    assert featured["catch2"] == "vcpkg.json: feature tests"
    assert c["openssl"]["scope"] == "required"
