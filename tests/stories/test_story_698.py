"""#698: versions of C/C++ builds from sources that state them, nothing guessed.

Als Entwickler eines C/C++-Produkts will ich, dass der Sammler eine Version
überall dort nennt, wo mein Repo sie belegt, und nirgends rät, damit weniger
Komponenten "nicht prüfbar" sind und keine falsch geprüft wird.

Lieferung and Abnahme: see the ticket; one test per source on a real
repository (fixtures with SOURCE.md) and a counter-check that a floating
revision stays without a version. Measurement: ~/uebergaben/
jochwacht-sbom-versionsquellen-cc-2026-12-08.md.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX, props


def _copy(name: str, to: Path) -> Path:
    shutil.copytree(FIX / name, to, ignore=shutil.ignore_patterns("SOURCE.md", "LICENSE*"))
    return to


def _by_name(b: Any) -> dict[str, dict[str, Any]]:
    return {c["name"]: c for c in b.components}


# --- 1. Cargo.toml without Cargo.lock (bugfix) -----------------------------

@pytest.mark.story(698)
def test_cargo_requirement_without_lock_is_no_version(tmp_path: Path, bill: Any) -> None:
    """flatbuffers: serde = "1.0" stood as version 1.0; Cargo reads ^1.0."""
    b = bill(_copy("flatbuffers_5eb190f", tmp_path / "flatbuffers"))
    comps = _by_name(b)
    for name, declared in (("serde", "^1.0"), ("bitflags", "^2.8.0"),
                           ("rustc_version", "^0.4.0")):
        assert "version" not in comps[name] or not comps[name]["version"], name
        assert props(comps[name])["jochwacht:declared-range"] == declared


@pytest.mark.story(698)
def test_cargo_exact_requirement_is_the_version(tmp_path: Path, bill: Any) -> None:
    """The counter-case: "=1.0.197" names one version."""
    proj = tmp_path / "p"
    proj.mkdir()
    (proj / "Cargo.toml").write_text(
        '[package]\nname = "p"\nversion = "0.1.0"\n[dependencies]\nserde = "=1.0.197"\n',
        encoding="utf-8")
    assert _by_name(bill(proj))["serde"]["version"] == "1.0.197"


# --- 2. FetchContent in *.cmake: a variable the project sets to a literal ---

@pytest.mark.story(698)
def test_fetch_tag_through_a_literal_variable(tmp_path: Path, bill: Any) -> None:
    """protobuf: GIT_TAG "${abseil-cpp-version}", set once in dependencies.cmake."""
    from jochwacht_sbom.sbom.cmake_fetches import CMakeLiterals

    CMakeLiterals.forget()
    comps = _by_name(bill(_copy("protobuf_d303348", tmp_path / "protobuf")))
    assert comps["absl"]["version"] == "20250814.1"
    assert comps["jsoncpp"]["version"] == "1.9.6"


@pytest.mark.story(698)
def test_fetch_tag_through_an_ambiguous_variable_stays_open(tmp_path: Path) -> None:
    """assimp: TINYUSDZ_GIT_TAG is set to two commits on two branches - no
    version; Meshlab_GIT_TAG is set once - its commit."""
    from jochwacht_sbom.sbom.cmake_fetches import CMakeFetches, CMakeLiterals

    CMakeLiterals.forget()
    root = _copy("assimp_013cf2c", tmp_path / "assimp")
    found = {d.name: d.version for d in CMakeFetches.declared(
        (root / "code" / "CMakeLists.txt").read_text(encoding="utf-8"), root)}
    assert found["tinyusdz_repo"] == ""
    assert found["meshlab_repo"] == "ad55b47a9b0700e7b427db6db287bb3a39aa31e7"


@pytest.mark.story(698)
@pytest.mark.parametrize("setting", [
    'option(LIB_TAG "the tag" ON)\nset(LIB_TAG "v1.2.3")',   # an option may override
    'set(LIB_TAG "v1.2.3" CACHE STRING "tag")',              # -D overrides a cache entry
    'set(LIB_TAG "${OTHER}")',                                 # not a literal
])
def test_fetch_tag_through_an_overridable_variable_stays_open(tmp_path: Path, bill: Any,
                                                             setting: str) -> None:
    from jochwacht_sbom.sbom.cmake_fetches import CMakeLiterals

    CMakeLiterals.forget()
    (tmp_path / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.16)\nproject(p C)\ninclude(FetchContent)\n"
        f"{setting}\nFetchContent_Declare(cjson GIT_REPOSITORY "
        "https://github.com/DaveGamble/cJSON.git GIT_TAG ${LIB_TAG})\n", encoding="utf-8")
    assert not _by_name(bill(tmp_path))["cjson"].get("version")


# --- 4. conandata.yml: a recipe that requires what its data lists ----------

@pytest.mark.story(698)
def test_conandata_requirements_of_curaengine(tmp_path: Path, bill: Any) -> None:
    """CuraEngine: for req in self.conan_data["requirements"]: self.requires(req)."""
    comps = _by_name(bill(_copy("curaengine_2dcc3ec", tmp_path / "CuraEngine")))
    assert comps["onetbb"]["version"] == "2022.3.0"
    assert comps["libpng"]["version"] == "1.6.48"
    assert comps["cura-formulae-engine"]["version"] == "1.2.1"
    arcus = comps["arcus"]
    assert (arcus["version"], arcus["scope"]) == ("5.11.1", "optional")
    assert props(arcus)["jochwacht:condition"] == "conanfile.py: if self.options.enable_arcus"
    # a range in conandata.yml stays a range
    assert not comps["scripta"].get("version")
    assert props(comps["scripta"])["jochwacht:declared-range"] == ">=1.1.0"


@pytest.mark.story(698)
def test_conandata_without_the_key_stays_not_read(tmp_path: Path, bill: Any) -> None:
    """The counter-check: without conandata.yml nothing of it is invented."""
    proj = _copy("curaengine_2dcc3ec", tmp_path / "CuraEngine")
    (proj / "conandata.yml").unlink()
    comps = _by_name(bill(proj))
    assert "onetbb" not in comps and "arcus" not in comps
    assert comps["boost"]["version"] == "1.88.0"   # the literals stay


# --- 5. Meson wraps: the fallback, marked, never the version ---------------

def _fallback(comp: dict[str, Any]) -> dict[str, str]:
    return {k.removeprefix("jochwacht:"): v for k, v in props(comp).items()
            if k.startswith("jochwacht:fallback-")}


@pytest.mark.story(698)
def test_meson_wrap_names_the_fallback_of_gtk(tmp_path: Path, bill: Any) -> None:
    """GTK: wayland.wrap at the release 1.24.0 provides wayland-egl."""
    comps = _by_name(bill(_copy("gtk_f8e4d91", tmp_path / "gtk")))
    egl = comps["wayland-egl"]
    assert not egl.get("version")          # the system may provide it: not known
    assert _fallback(egl) == {"fallback-source": "subprojects/wayland.wrap",
                              "fallback-version": "1.24.0"}
    assert _fallback(comps["epoxy"]) == {
        "fallback-source": "subprojects/libepoxy.wrap",
        "fallback-commit": "2df68f811fc1a5f0a6d372ecdb887333ad3f540f"}


@pytest.mark.story(698)
def test_meson_wrap_on_a_branch_gives_no_fallback_version(tmp_path: Path, bill: Any) -> None:
    """The counter-check: pango.wrap follows the branch main; gstreamer's 1.28
    may be a branch, offline not known."""
    comps = _by_name(bill(_copy("gtk_f8e4d91", tmp_path / "gtk")))
    assert _fallback(comps["pangowin32"]) == {"fallback-source": "subprojects/pango.wrap",
                                              "fallback-revision": "main"}
    assert "fallback-version" not in _fallback(comps["gstreamer-gl-1.0"])


@pytest.mark.story(698)
def test_a_name_two_wraps_provide_marks_nothing(tmp_path: Path, bill: Any) -> None:
    proj = _copy("gtk_f8e4d91", tmp_path / "gtk")
    wrap = proj / "subprojects" / "wayland.wrap"
    (proj / "subprojects" / "wayland-old.wrap").write_text(
        wrap.read_text(encoding="utf-8").replace("1.24.0", "1.22.0"), encoding="utf-8")
    assert not _fallback(_by_name(bill(proj))["wayland-egl"])
