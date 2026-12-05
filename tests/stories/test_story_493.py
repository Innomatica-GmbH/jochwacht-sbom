"""#493: conanfile.txt ranges and the sections that do not ship.

Measured 05.12.2026 (ecosystem series): a range stood as the version (coz
63f83f4 libelfin "[>=0.3]", xtuml/masl 7a59e1f 40 times "[>=1.0 <2]", its
@xtuml dropped, the "Without a version" count missed them all);
[build_requires] was listed required (coz bzip2, sqlite3); [tool_requires]
and [test_requires] were not read. Real cases: the coz and masl clones of
the story workflow (JW_STORY_COZ, JW_STORY_MASL), and the conanfile.txt of
openvino fffd1fa ([tool_requires], two packages in both sections) and
faker-cxx aba5706 ([test_requires]) as fixtures.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX, props


def _tree(var: str) -> Path:
    where = os.environ.get(var, "")
    if not where or not (Path(where) / ".git").exists():
        pytest.fail(f"{var} must name the clone the story workflow prepares")
    return Path(where)


def _conan(comps: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {c["name"]: c for c in comps if c.get("purl", "").startswith("pkg:conan/")}


@pytest.mark.story(493)
def test_coz_range_is_declared_and_build_requires_do_not_ship(bill: Any) -> None:
    c = _conan(bill(_tree("JW_STORY_COZ")).components)
    assert "version" not in c["libelfin"]
    assert (props(c["libelfin"])["jochwacht:declared-range"], c["libelfin"]["scope"]) == \
        (">=0.3", "required")
    for name in ("bzip2", "sqlite3"):
        assert c[name]["scope"] == "excluded"
        assert props(c[name])["jochwacht:not-shipped-reason"] == \
            "conanfile.txt [build_requires]: a tool to build with, not shipped"


@pytest.mark.story(493)
def test_masl_ranges_keep_their_user_and_count_as_without_version(bill: Any) -> None:
    root = _tree("JW_STORY_MASL")
    b = bill(root)
    c = _conan(b.components)
    # the 40 of all/conanfile.txt (since #500 the recipes add more)
    names = [line.split("/", 1)[0] for line in
             (root / "all" / "conanfile.txt").read_text(encoding="utf-8").splitlines()
             if "/[" in line]
    assert len(names) == 40
    for name in names:
        assert "version" not in c[name] and c[name]["purl"].endswith("?user=xtuml"), name
        assert props(c[name])["jochwacht:declared-range"].startswith(">=")
    assert props(c["xtuml_sql"])["jochwacht:declared-range"] == ">=1.0 <2"
    assert "declared only as a range (xtuml_amqp_client >=1.0 <2)" in " ".join(b.output.split())


@pytest.mark.story(493)
def test_openvino_tool_requires_and_what_also_ships(bill: Any) -> None:
    c = _conan(bill(FIX / "openvino_fffd1fa").components)
    assert {n for n, x in c.items() if x["scope"] == "excluded"} == {"cmake", "pkgconf", "patchelf"}
    # protobuf and flatbuffers stand in [requires] and [tool_requires]: shipped
    assert (c["protobuf"]["version"], c["protobuf"]["scope"]) == ("6.33.5", "required")
    assert c["flatbuffers"]["scope"] == "required"


@pytest.mark.story(493)
def test_faker_cxx_test_requires_do_not_ship(bill: Any) -> None:
    c = _conan(bill(FIX / "faker_cxx_aba5706").components)
    assert (c["gtest"]["version"], c["gtest"]["scope"]) == ("1.18.0", "excluded")
    assert props(c["gtest"])["jochwacht:not-shipped-reason"] == \
        "conanfile.txt [test_requires]: needed for tests only, not shipped"
