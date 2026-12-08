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
