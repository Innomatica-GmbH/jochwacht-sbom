"""story(300): the tool says clearly when the bill is incomplete.

The real cases: home-assistant/core 89ccb2a (requirements_all.txt with
``-r``, tests/e2e/pnpm-lock.yaml with two YAML documents; kunde2: 84 instead
of ~1175 pinned packages) and kunde1's broken lockfiles (03.12.2026: "No
external components found … plausible", exit 0). kunde5 (comment of
03.12.2026): a build system without a reader must count as an incomplete
bill, not as a note in the middle.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX, scope

pytestmark = pytest.mark.story(300)

HA = FIX / "home_assistant_89ccb2a"


@pytest.mark.parametrize(("name", "text"), [
    ("Cargo.lock", '[[package]\nname = "serde"\n'),
    ("package-lock.json", '{"lockfileVersion": 3, "packages": {\n'),
])
def test_a_broken_lockfile_ends_the_run_as_incomplete_never_plausible(
        tmp_path: Path, bill: Any, name: str, text: str) -> None:
    proj = tmp_path / "p"
    proj.mkdir()
    (proj / name).write_text(text, encoding="utf-8")
    b = bill(proj)
    assert b.last_line.startswith(
        "Bill incomplete: 1 file(s) not read or not understood, what they hold is not in "
        f"the bill: {name} (")
    assert "plausible" not in b.output


def test_requirements_all_with_r_is_read(tmp_path: Path, bill: Any) -> None:
    proj = tmp_path / "core"
    proj.mkdir()
    for name in ("requirements.txt", "requirements_all.txt", "requirements_test.txt",
                 "requirements_test_pre_commit.txt"):
        shutil.copy(HA / name, proj / name)
    b = bill(proj)
    shipped = [c for c in b.of("pkg:pypi/") if scope(c) == "required"]
    assert len(shipped) > 1175, len(shipped)
    assert "requirements_all.txt (1196)" in b.output
    assert "Bill incomplete" not in b.output


def test_the_pnpm_lockfile_with_two_documents_is_read(tmp_path: Path, bill: Any) -> None:
    proj = tmp_path / "core"
    shutil.copytree(HA / "tests", proj / "tests")
    b = bill(proj)
    assert sorted((c["name"], c["version"]) for c in b.components) == [
        ("@playwright/test", "1.65.1"), ("playwright", "1.65.1"), ("playwright-core", "1.65.1")]
    assert "Bill incomplete" not in b.output


def test_a_lockfile_without_reader_makes_the_bill_incomplete(tmp_path: Path,
                                                            bill: Any) -> None:
    proj = tmp_path / "p"
    proj.mkdir()
    (proj / "requirements.txt").write_text("six==1.16.0\n", encoding="utf-8")
    (proj / "Gemfile.lock").write_text("GEM\n  specs:\n    rack (3.0.8)\n", encoding="utf-8")
    b = bill(proj)
    assert b.exit_code == 0
    assert b.last_line.startswith(
        "Bill incomplete: build files this collector has no reader for, what they declare "
        "is not in the bill: rubygems (1)")
