"""#300: the tool says clearly when the bill is incomplete.

kunde1 and kunde2 (03.12.2026, 0.21.1; measured again with 0.22.0 on
04.12.2026): a broken package-lock.json or Cargo.lock gave "Failed to
parse …" in the middle, then "No external components found … For a
self-contained library that is plausible." and exit 0; home-assistant/core
``tests/e2e/pnpm-lock.yaml`` (two YAML documents) was not read; ``-r`` in a
requirements.txt was not followed (pinterest/querybook: 1 of 3 here, only a
regex fallback without versions there). Real files: tests/fixtures/
querybook_15c2420 and home_assistant_89ccb2a.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from jochwacht_sbom.cli import main
from jochwacht_sbom.sbom.scanner import is_dev_requirements_file

FIX = Path(__file__).resolve().parent / "fixtures"


def _run(proj: Path) -> tuple[list[dict[str, Any]], str, int]:
    res = CliRunner().invoke(main, [str(proj), "--sbom", str(proj.parent / "bill.json")])
    comps: list[dict[str, Any]] = []
    if (proj.parent / "bill.json").exists():
        comps = json.loads((proj.parent / "bill.json").read_text(encoding="utf-8"))["components"]
    return comps, res.output, res.exit_code


def _props(comp: dict[str, Any]) -> dict[str, str]:
    return {p["name"]: p["value"] for p in comp.get("properties", [])}


@pytest.mark.parametrize(("name", "text"), [
    ("Cargo.lock", '[[package]\nname = "serde"\n'),
    ("package-lock.json", '{"lockfileVersion": 3, "packages": {\n'),
])
def test_a_broken_lockfile_is_named_at_the_end_never_plausible(
        tmp_path: Path, name: str, text: str) -> None:
    proj = tmp_path / "p"
    proj.mkdir()
    (proj / name).write_text(text, encoding="utf-8")
    _, out, code = _run(proj)
    last = " ".join(out.strip().splitlines()[-1].split())
    assert last.startswith("Bill incomplete: 1 file(s) not read or not understood, what "
                           f"they hold is not in the bill: {name} (")
    assert "plausible" not in out and "No components found in what could be read" in out
    assert code == 0


def test_a_broken_lockfile_beside_a_good_one_is_named_too(tmp_path: Path) -> None:
    proj = tmp_path / "p"
    (proj / "web").mkdir(parents=True)
    (proj / "requirements.txt").write_text("six==1.16.0\n", encoding="utf-8")
    (proj / "web" / "package-lock.json").write_text("{", encoding="utf-8")
    comps, out, _ = _run(proj)
    assert [c["name"] for c in comps] == ["six"]
    assert "not in the bill: web/package-lock.json (" in " ".join(out.split())


def test_the_pnpm_lockfile_with_two_documents_of_home_assistant(tmp_path: Path) -> None:
    proj = tmp_path / "core"
    shutil.copytree(FIX / "home_assistant_89ccb2a" / "tests", proj / "tests")
    comps, out, _ = _run(proj)
    assert sorted((c["name"], c["version"]) for c in comps) == [
        ("@playwright/test", "1.65.1"), ("playwright", "1.65.1"),
        ("playwright-core", "1.65.1")]
    # the first document is pnpm's own environment: pnpm for every platform
    assert not any(c["name"].startswith("@pnpm/") for c in comps)
    assert "Bill incomplete" not in out and "Failed to parse" not in out


def test_r_is_followed_as_pip_does_querybook(tmp_path: Path) -> None:
    proj = tmp_path / "querybook"
    shutil.copytree(FIX / "querybook_15c2420", proj)
    comps, out, _ = _run(proj)
    by = {c["name"]: c for c in comps}
    base = [ln.split("#")[0].strip() for ln in
            (proj / "requirements" / "base.txt").read_text(encoding="utf-8").splitlines()]
    pinned = {ln.split("==")[0].split("[")[0] for ln in base if "==" in ln}
    assert len(pinned) == 26 and pinned <= set(by)
    assert all(by[n].get("scope", "required") == "required" for n in pinned)
    assert by["flask"]["version"] == "2.2.2"
    # dev.txt is development material beside the production base.txt
    for name in ("black", "pre-commit", "pygithub", "ipython"):
        assert by[name]["scope"] == "excluded", name
        assert _props(by[name])["jochwacht:not-shipped-reason"] == "requirements file 'dev.txt'"
    # in base.txt and dev.txt: ships
    assert by["setuptools"].get("scope", "required") == "required"
    assert "Bill incomplete" not in out
    flat = " ".join(out.split())
    assert ("8 component(s) marked scope=excluded as development material the project "
            "names so (dependency group, requirements file)") in flat
    assert "target environment" not in flat           # no marker was involved


def test_a_dev_group_of_pyproject_is_no_target_environment(tmp_path: Path) -> None:
    """Found with #300: since the markers (0.19) a dependency group 'dev' was
    reported as "not shipped into any target environment"."""
    proj = tmp_path / "p"
    proj.mkdir()
    (proj / "pyproject.toml").write_text(
        '[project]\nname = "x"\ndependencies = ["six==1.16.0"]\n'
        '[dependency-groups]\ndev = ["pytest==8.0.0"]\n', encoding="utf-8")
    comps, out, _ = _run(proj)
    flat = " ".join(out.split())
    assert "target environment" not in flat
    assert "1 component(s) marked scope=excluded as development material" in flat
    assert {c["name"]: c.get("scope", "required") for c in comps} == {
        "six": "required", "pytest": "excluded"}


def test_an_include_out_of_the_folder_or_missing_is_named_not_read(tmp_path: Path) -> None:
    outside = tmp_path / "secret.txt"
    outside.write_text("evil==1.0\n", encoding="utf-8")
    proj = tmp_path / "p"
    proj.mkdir()
    (proj / "requirements.txt").write_text(
        "-r ../secret.txt\n--requirement=missing.txt\nsix==1.16.0\n", encoding="utf-8")
    comps, out, _ = _run(proj)
    assert [c["name"] for c in comps] == ["six"]
    flat = " ".join(out.split())
    assert "Bill incomplete: 2 file(s) not read or not understood" in flat
    assert "../secret.txt (-r in requirements.txt: missing or outside the scanned folder)" \
        in flat
    assert "missing.txt (-r in requirements.txt: missing or outside" in flat


def test_includes_in_a_circle_are_read_once(tmp_path: Path) -> None:
    proj = tmp_path / "p"
    proj.mkdir()
    (proj / "requirements.txt").write_text("-r a.txt\nsix==1.16.0\n", encoding="utf-8")
    (proj / "a.txt").write_text("-r requirements.txt\nidna==3.7\n", encoding="utf-8")
    comps, out, code = _run(proj)
    assert sorted(c["name"] for c in comps) == ["idna", "six"] and code == 0
    assert "Bill incomplete" not in out


def test_a_dev_include_alone_is_not_marked(tmp_path: Path) -> None:
    """Unknown is not "dev": without production requirements nothing is
    excluded, as with dependency groups."""
    proj = tmp_path / "p"
    proj.mkdir()
    (proj / "requirements.txt").write_text("-r requirements-dev.txt\n", encoding="utf-8")
    (proj / "requirements-dev.txt").write_text("pytest==8.0.0\n", encoding="utf-8")
    comps, _, _ = _run(proj)
    assert [(c["name"], c.get("scope", "required")) for c in comps] == [("pytest", "required")]


@pytest.mark.parametrize(("name", "dev"), [
    ("dev.txt", True), ("requirements-test.txt", True), ("requirements_docs.txt", True),
    ("test-unit.txt", True), ("linting.txt", True), ("base.txt", False),
    ("requirements.txt", False), ("requirements_all.txt", False), ("prod.txt", False),
    ("requirements_test_pre_commit.txt", True), ("pre-commit.txt", True), ("unit.txt", False),
    ("optionals.txt", False), ("doc-processing.txt", False),
])
def test_which_requirements_file_names_say_development(name: str, dev: bool) -> None:
    assert is_dev_requirements_file(name) is dev


def test_a_marker_no_target_reaches_keeps_its_own_words(tmp_path: Path) -> None:
    proj = tmp_path / "p"
    proj.mkdir()
    (proj / "requirements.txt").write_text(
        'six==1.16.0\nonnx==1.19.0 ; python_version >= "3.13"\n', encoding="utf-8")
    res = CliRunner().invoke(main, [str(proj), "--target-env", "python=3.10"])
    flat = " ".join(res.output.split())
    assert "1 resolution(s) are not shipped into any target environment" in flat
    assert "1 component(s) marked scope=excluded because no target environment" in flat
    assert "as development material" not in flat


def test_the_readme_says_it() -> None:
    readme = " ".join((Path(__file__).resolve().parents[1] / "docs" / "bill.md")
                      .read_text(encoding="utf-8").split())
    assert "**An incomplete bill says so.**" in readme
    assert "`-r FILE` is followed as pip does" in readme
    assert "a line in `.jochwachtignore` leaves one out" in readme


# --- requirements*.txt as entry, the role by the name (coordination 04.12.2026) ------

def _ha(tmp_path: Path) -> Path:
    proj = tmp_path / "core"
    proj.mkdir()
    for name in ("requirements.txt", "requirements_all.txt", "requirements_test.txt",
                 "requirements_test_pre_commit.txt"):
        shutil.copy(FIX / "home_assistant_89ccb2a" / name, proj / name)
    return proj


def test_home_assistant_requirements_all_is_read_and_named(tmp_path: Path) -> None:
    """The ticket expected ~1175 instead of 84: requirements_all.txt includes
    requirements.txt (not the other way round) and is read as an entry now."""
    comps, out, code = _run(_ha(tmp_path))
    flat = " ".join(out.split())
    pins = [ln.split("#")[0].split("==")[0].split("[")[0].strip().lower() for ln in
            (FIX / "home_assistant_89ccb2a" / "requirements_all.txt")
            .read_text(encoding="utf-8").splitlines() if "==" in ln.split("#")[0]]
    assert len(pins) == 1196
    norm = {c["name"].lower().replace("_", "-").replace(".", "-"): c for c in comps}
    shipped = {n for n, c in norm.items() if c.get("scope", "required") == "required"}
    assert {p.replace("_", "-").replace(".", "-") for p in pins} <= shipped
    assert len(shipped) > 1175 and code == 0
    assert ("pip requirements files read (4): requirements.txt (61), "
            "requirements_all.txt (1196), requirements_test.txt (48, development "
            "material: excluded), requirements_test_pre_commit.txt (4, development "
            "material: excluded). Leave one out with a line in .jochwachtignore.") in flat
    pytest_cov = norm["pytest-cov"]
    assert pytest_cov["scope"] == "excluded"
    assert _props(pytest_cov)["jochwacht:not-shipped-reason"] == (
        "requirements file 'requirements_test.txt'")


def test_a_line_in_jochwachtignore_leaves_a_requirements_file_out(tmp_path: Path) -> None:
    proj = _ha(tmp_path)
    (proj / ".jochwachtignore").write_text("requirements_all.txt\n", encoding="utf-8")
    comps, out, _ = _run(proj)
    flat = " ".join(out.split())
    assert "requirements_all.txt" not in flat
    assert "pip requirements files read (3): requirements.txt (61)," in flat
    assert len([c for c in comps if c.get("scope", "required") == "required"]) < 100


def test_a_requirements_folder_beside_production(tmp_path: Path) -> None:
    proj = tmp_path / "p"
    (proj / "requirements").mkdir(parents=True)
    (proj / "requirements.txt").write_text("-r requirements/base.txt\n", encoding="utf-8")
    (proj / "requirements" / "base.txt").write_text("flask==3.0.0\n", encoding="utf-8")
    (proj / "requirements" / "testing.txt").write_text("pytest==8.0.0\n", encoding="utf-8")
    (proj / "requirements" / "prod.txt").write_text("gunicorn==22.0.0\n", encoding="utf-8")
    comps, out, _ = _run(proj)
    roles = {c["name"]: c.get("scope", "required") for c in comps}
    assert roles == {"flask": "required", "gunicorn": "required", "pytest": "excluded"}
    flat = " ".join(out.split())
    assert ("requirements.txt (0), requirements/base.txt (1), requirements/prod.txt (1), "
            "requirements/testing.txt (1, development material: excluded)") in flat


def test_a_dev_requirements_file_alone_is_not_marked(tmp_path: Path) -> None:
    proj = tmp_path / "p"
    proj.mkdir()
    (proj / "requirements-dev.txt").write_text("pytest==8.0.0\n", encoding="utf-8")
    comps, _, _ = _run(proj)
    assert [(c["name"], c.get("scope", "required")) for c in comps] == [("pytest", "required")]
