"""#701 (S3 of epic #706): a configured Meson build decides.

Measured 08.12.2026 on two real Meson projects with a real configured build
(meson 1.3.2): HarfBuzz 65d87e6 and json-glib d7dac63. jochwacht-sbom
0.23.0 listed every Meson dependency without a version and "optional",
also those the build found, and those it did not find like the others.
Now a found one carries the build's version with its evidence and is in the
build; one the build did not find is excluded, "not in the build".
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX, props, scope, valid_cyclonedx

EVIDENCE = "build/meson-info/intro-dependencies.json"


def _by(b: Any) -> dict[str, dict[str, Any]]:
    return {c["name"]: c for c in b.components}


@pytest.mark.story(701)
def test_harfbuzz_found_with_version_not_found_not_in_the_build(
        tmp_path: Path, bill: Any) -> None:
    proj = tmp_path / "harfbuzz"
    shutil.copytree(FIX / "harfbuzz_65d87e6", proj)
    b = bill(proj)
    assert b.exit_code == 0, b.output
    c = _by(b)
    for name, version in (("freetype2", "26.1.20"), ("glib-2.0", "2.80.0"),
                          ("cairo", "1.18.0"), ("cairo-ft", "1.18.0")):
        assert c[name]["version"] == version, name
        assert scope(c[name]) == "required"
        assert props(c[name])["jochwacht:evidence:version"] == f"{EVIDENCE}: {name}"
    for name in ("chafa", "graphite2", "iwasm"):
        assert scope(c[name]) == "excluded" and "version" not in c[name], name
        assert props(c[name])["jochwacht:not-in-build"] == EVIDENCE
        assert props(c[name])["jochwacht:not-shipped-reason"] == (
            "not in the build: the configured Meson build did not find it")
    # the project's own libraries (meson.override_dependency): unchanged
    assert scope(c["harfbuzz-subset"]) == "optional"
    # Meson's CMake probe (build/meson-private/cmake_glew) is no CMake build
    assert "jochwacht:not-in-build" not in props(c["GLEW"])
    assert b.doc["metadata"]["lifecycles"] == [{"phase": "build"}]
    valid_cyclonedx(b.doc)


@pytest.mark.story(701)
def test_json_glib_found_with_version(tmp_path: Path, bill: Any) -> None:
    proj = tmp_path / "json-glib"
    shutil.copytree(FIX / "json-glib_d7dac63", proj)
    b = bill(proj)
    gio = _by(b)["gio-2.0"]
    assert gio["version"] == "2.80.0" and scope(gio) == "required"
    assert props(gio)["jochwacht:evidence:version"] == f"{EVIDENCE}: gio-2.0"


@pytest.mark.story(701)
def test_without_the_build_folder_as_before(
        tmp_path: Path, bill: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """The counter-check: the same sources without build/. Nothing decided.
    Without the machine's pkg-config: what it has differs per machine."""
    monkeypatch.setenv("JOCHWACHT_NO_SYSRESOLVE", "1")
    proj = tmp_path / "harfbuzz"
    shutil.copytree(FIX / "harfbuzz_65d87e6", proj, ignore=shutil.ignore_patterns("build"))
    b = bill(proj)
    c = _by(b)
    for name in ("freetype2", "chafa", "glib-2.0"):
        assert scope(c[name]) == "optional" and "version" not in c[name], name
    names = {p["name"] for comp in b.components for p in comp.get("properties", [])}
    assert not names & {"jochwacht:evidence:version", "jochwacht:not-in-build"}
    assert b.doc["metadata"]["lifecycles"] == [{"phase": "design"}]


@pytest.mark.story(701)
def test_a_meson_build_folder_outside_with_build_dir(tmp_path: Path, bill: Any) -> None:
    proj = tmp_path / "json-glib"
    shutil.copytree(FIX / "json-glib_d7dac63", proj, ignore=shutil.ignore_patterns("build"))
    out = tmp_path / "ci-out" / "jg-build"
    shutil.copytree(FIX / "json-glib_d7dac63" / "build", out)
    b = bill(proj, "--build-dir", str(out))
    assert b.exit_code == 0, b.output
    assert props(_by(b)["gio-2.0"])["jochwacht:evidence:version"] == (
        "<--build-dir>/meson-info/intro-dependencies.json: gio-2.0")
    assert "ci-out" not in str(b.doc) and "jg-build" not in str(b.doc)
