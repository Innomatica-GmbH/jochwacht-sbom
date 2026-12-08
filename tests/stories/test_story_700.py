"""#700 (S2 of epic #706): the bill states what the build built.

Measured 08.12.2026 on paho.mqtt.c e9bc8c2, configured with
PAHO_WITH_SSL=TRUE (a real build/CMakeCache.txt, OpenSSL 3.0.13):
jochwacht-sbom 0.23.0 wrote OpenSSL 3.0.13 without saying where the version
came from, and LibreSSL, whose branch the build does not take, vanished from
the bill without a word. Now the version names its evidence
(jochwacht:evidence:version) and LibreSSL is listed, excluded, "not in the
build", with the cache (jochwacht:not-in-build).
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX, props, scope, valid_cyclonedx


def _by(b: Any) -> dict[str, dict[str, Any]]:
    return {c["name"]: c for c in b.components}


@pytest.mark.story(700)
def test_the_build_folder_states_the_version_and_what_is_not_built(
        tmp_path: Path, bill: Any) -> None:
    proj = tmp_path / "paho"
    shutil.copytree(FIX / "paho_e9bc8c2", proj)
    b = bill(proj)
    assert b.exit_code == 0, b.output
    c = _by(b)
    assert c["OpenSSL"]["version"] == "3.0.13"
    assert props(c["OpenSSL"])["jochwacht:evidence:version"] == (
        "build/CMakeCache.txt: _OPENSSL_VERSION")
    libre = c["LibreSSL"]
    assert scope(libre) == "excluded" and "version" not in libre
    assert props(libre)["jochwacht:not-in-build"] == "build/CMakeCache.txt"
    assert "PAHO_WITH_LIBRESSL" in props(libre)["jochwacht:not-shipped-reason"]
    assert b.doc["metadata"]["lifecycles"] == [{"phase": "build"}]
    valid_cyclonedx(b.doc)


@pytest.mark.story(700)
def test_without_the_build_folder_no_evidence_and_no_build_state(
        tmp_path: Path, bill: Any) -> None:
    """The counter-check: the same sources without build/. Nothing is said
    about a build: no evidence, no "not in the build", no version."""
    proj = tmp_path / "paho"
    shutil.copytree(FIX / "paho_e9bc8c2", proj, ignore=shutil.ignore_patterns("build"))
    b = bill(proj)
    c = _by(b)
    assert {"OpenSSL", "LibreSSL"} <= set(c)
    assert "version" not in c["OpenSSL"]
    names = {p["name"] for comp in b.components for p in comp.get("properties", [])}
    assert not names & {"jochwacht:evidence:version", "jochwacht:not-in-build"}
    assert b.doc["metadata"]["lifecycles"] == [{"phase": "design"}]


@pytest.mark.story(700)
def test_a_build_folder_outside_is_read_and_its_path_never_written(
        tmp_path: Path, bill: Any) -> None:
    proj = tmp_path / "paho"
    shutil.copytree(FIX / "paho_e9bc8c2", proj, ignore=shutil.ignore_patterns("build"))
    out = tmp_path / "ci-out" / "paho-build"
    shutil.copytree(FIX / "paho_e9bc8c2" / "build", out)
    b = bill(proj, "--build-dir", str(out))
    assert b.exit_code == 0, b.output
    c = _by(b)
    assert props(c["OpenSSL"])["jochwacht:evidence:version"] == (
        "<--build-dir>/CMakeCache.txt: _OPENSSL_VERSION")
    assert props(c["LibreSSL"])["jochwacht:not-in-build"] == "<--build-dir>/CMakeCache.txt"
    assert "ci-out" not in str(b.doc) and "paho-build" not in str(b.doc)
    valid_cyclonedx(b.doc)
