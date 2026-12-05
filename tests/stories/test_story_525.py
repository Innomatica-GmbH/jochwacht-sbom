"""#525: recipes of Yocto layers, Buildroot external trees and OpenWrt feeds.

Decided by the coordination 05.12.2026: the tree's own recipes and packages
are named as "declared, not resolved" — name and version from literals
only, nothing resolved, nothing run, scope optional, the reason pointing to
the build system's own SBOM. Before, a layer or tree was only counted as
"no reader". Real cases: meta-raspberrypi f4276b3 (47 recipes, an image
and a package group are none; 30 .bbappend named), home-assistant
operating-system 719decb buildroot-external (19 packages; two with
SITE_METHOD local are the project's own source; a defconfig selecting a
package is its condition), openwrt/routing ea8633d (10 package Makefiles).
"""

from __future__ import annotations

from typing import Any

import pytest
from storykit import FIX, props


def _recipes(components: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for c in components:
        if any(p["name"] == "jochwacht:recipe" for p in c.get("properties", [])):
            out.setdefault(c["name"], []).append(c)
    return out


def _conditions(comp: dict[str, Any]) -> list[str]:
    return [p["value"] for p in comp.get("properties", []) if p["name"] == "jochwacht:condition"]


@pytest.mark.story(525)
def test_yocto_layer_recipes_are_declared(bill: Any) -> None:
    run = bill(FIX / "meta_raspberrypi_f4276b3")
    rec = _recipes(run.components)
    assert sum(map(len, rec.values())) == 47
    assert all(c["scope"] == "optional" for cs in rec.values() for c in cs)
    assert "rpi-test-image" not in rec and "packagegroup-rpi-test" not in rec
    # <PN>_<PV>.bb; a literal PV wins; _git or a PV with ${…} is no version
    assert sorted(c["version"] for c in rec["linux-raspberrypi"]) == \
        ["6.1", "6.12", "6.18", "6.6"]
    [userland] = rec["userland"]
    assert userland["version"] == "20242312"              # PV = "20242312"
    assert [c.get("version") for c in rec["raspidmx"]] == [None]  # 0.0+git${SRCPV}
    assert [c.get("version") for c in rec["pi-blaster"]] == [None]  # pi-blaster_git.bb
    assert userland["purl"] == "pkg:yocto/userland@20242312"
    p = props(userland)
    assert p["jochwacht:recipe-file"] == "recipes-graphics/userland/userland_git.bb"
    assert "create-spdx" in p["jochwacht:not-resolved-reason"]
    out = " ".join(run.output.split())
    assert "47 yocto recipe(s)/package(s) declared, not resolved" in out
    assert "yocto-bbappend (30)" in out


@pytest.mark.story(525)
def test_buildroot_external_packages_are_declared(bill: Any) -> None:
    run = bill(FIX / "haos_buildroot_external_719decb")
    rec = _recipes(run.components)
    assert len(rec) == 19 and "hassio" not in rec and "bluetooth-rtl8723" not in rec
    [agent] = rec["os-agent"]
    assert (agent["version"], agent["scope"]) == ("1.14.0", "optional")
    boards = _conditions(agent)
    assert len(boards) == 14 and all(b.startswith("defconfig ") for b in boards)
    assert "defconfig rpi4_64_defconfig" in boards
    [tempio] = rec["tempio"]
    assert tempio["version"] == "2026.07.0" and not _conditions(tempio)
    assert [c.get("version") for c in rec["lxd-guest-agent"]] == [None]
    assert "utils/generate-cyclonedx" in props(agent)["jochwacht:not-resolved-reason"]
    out = " ".join(run.output.split())
    assert "19 buildroot recipe(s)/package(s) declared, not resolved" in out
    # coordination 05.12.2026: the count line names the conditional ones too
    assert "Found 4 components +15 conditional (buildroot)" in out


@pytest.mark.story(525)
def test_openwrt_packages_are_declared(bill: Any) -> None:
    run = bill(FIX / "openwrt_routing_ea8633d")
    rec = _recipes(run.components)
    assert len(rec) == 10
    [ahcpd] = rec["ahcpd"]
    assert (ahcpd["purl"], ahcpd["scope"]) == ("pkg:openwrt/ahcpd@0.53", "optional")
    assert props(ahcpd)["jochwacht:recipe-file"] == "ahcpd/Makefile"
    assert "CONFIG_JSON_CYCLONEDX_SBOM" in props(ahcpd)["jochwacht:not-resolved-reason"]
    assert sum(1 for cs in rec.values() if "version" not in cs[0]) == 3
    # coordination 05.12.2026: a git source's PKG_SOURCE_VERSION is its commit
    commits = {n: props(cs[0]).get("jochwacht:git-commit") for n, cs in rec.items()
               if "version" not in cs[0]}
    assert commits == {"batmand": "2f62b17d4132f82c4716b672101eb7faa916192a",
                       "vis": "7710cce42e8d63ea114056a4a140835d4a452933",
                       "ohybridproxy": "0dfef1eb5f067250a5f24a899536879ea4fdc4c5"}
    assert "jochwacht:git-commit" not in props(ahcpd)
