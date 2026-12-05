"""#486: library targets fold into their library only when it is in the bill."""

from __future__ import annotations

from jochwacht_sbom.collector import _fold_library_targets
from jochwacht_sbom.payload import CheckComponent


def _c(name: str, version: str = "", declared: str = "") -> CheckComponent:
    return CheckComponent(name=name, version=version, ecosystem="cmake",
                          declared_range=declared)


def test_without_the_library_a_target_name_stays() -> None:
    comps = [_c("mbedcrypto"), _c("mbedx509"), _c("zlib", "1.3.1")]
    assert [c.name for c in _fold_library_targets(comps)] == ["mbedcrypto", "mbedx509", "zlib"]


def test_a_versioned_target_name_is_not_folded() -> None:
    comps = [_c("lwIP", "2.0.3"), _c("lwipcore", "2.1.0")]
    assert [c.name for c in _fold_library_targets(comps)] == ["lwIP", "lwipcore"]


def test_targets_fold_into_the_library_whatever_its_case() -> None:
    comps = [_c("lwIP", "2.0.3"), _c("lwipcore"), _c("lwipallapps"), _c("curl")]
    out = _fold_library_targets(comps)
    assert [c.name for c in out] == ["lwIP", "curl"]
    assert out[0].properties["library-targets"] == "lwipallapps, lwipcore"


def test_every_name_of_the_list_follows_the_one_rule() -> None:
    # #486 (coordination: one name rule, #475): names and targets of
    # sbom/data/library_targets.yaml are CMake names by CMAKE_NAME
    import re
    from pathlib import Path

    import yaml

    from jochwacht_sbom.analyzer.parsers.cmake import CMAKE_NAME

    data = Path(__file__).resolve().parents[1] / "src" / "jochwacht_sbom" / "sbom" / "data"
    doc = yaml.safe_load((data / "library_targets.yaml").read_text(encoding="utf-8"))
    names = [n for lib in doc["libraries"] for n in (*lib["names"], *lib["targets"])]
    assert names
    assert [n for n in names if not re.fullmatch(CMAKE_NAME, n)] == []
