"""#666: a development requirements file beside a manifest is excluded.

Als Entwickler eines Python-Projekts will ich, dass jochwacht-sbom die
Werkzeuge aus requirements-dev.txt als Entwicklungsmaterial führt, auch wenn
daneben keine requirements.txt, sondern nur pyproject.toml steht, damit die
Stückliste nur nennt, was ausgeliefert wird.

Lieferung: production beside a requirements file named as development
material is also [project].dependencies (or Poetry's) in pyproject.toml, or
install_requires in setup.cfg / setup.py (sbom/requirement_files.py).
Abnahme: on requests 76dfda3 (the parity corpus case pip-requirements, CI run
jochwacht-paritaet #29: six UNLISTED lines) the six tools of
requirements-dev.txt are excluded with the file as the reason; the production
dependencies stay required. Fixture: the real files (SOURCE.md).
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX, props, scope

DEV = {"pytest", "pytest-cov", "pytest-httpbin", "httpbin", "trustme", "wheel"}


def _requests(to: Path, *, keep_deps: bool = True) -> Path:
    shutil.copytree(FIX / "requests_76dfda3", to,
                    ignore=shutil.ignore_patterns("SOURCE.md", "LICENSE"))
    if not keep_deps:
        toml = to / "pyproject.toml"
        text = toml.read_text(encoding="utf-8")
        start = text.index("dependencies = [")
        end = text.index("]", start) + 1
        toml.write_text(text[:start] + "dependencies = []" + text[end:], encoding="utf-8")
    return to


@pytest.mark.story(666)
def test_dev_file_beside_project_dependencies_is_excluded(tmp_path: Path,
                                                          bill: Any) -> None:
    b = bill(_requests(tmp_path / "requests"))
    by_name = {c["name"]: c for c in b.components}
    assert set(by_name) >= DEV
    for name in DEV:
        assert scope(by_name[name]) == "excluded", name
    # wheel stands only in requirements-dev.txt; the others are in the
    # dependency group 'test' as well, whose reason may come first
    assert (props(by_name["wheel"])["jochwacht:not-shipped-reason"]
            == "requirements file 'requirements-dev.txt'")
    assert scope(by_name["urllib3"]) == "required"


@pytest.mark.story(666)
def test_dev_file_without_production_beside_stays(tmp_path: Path, bill: Any) -> None:
    """Unknown is not "dev": with no production stated, wheel stays required."""
    b = bill(_requests(tmp_path / "requests", keep_deps=False))
    wheel = next(c for c in b.components if c["name"] == "wheel")
    assert scope(wheel) == "required"


@pytest.mark.story(666)
@pytest.mark.parametrize("manifest, text", [
    ("setup.cfg", "[options]\ninstall_requires =\n    urllib3>=1.26\n"),
    ("setup.py", "from setuptools import setup\nsetup(install_requires=['urllib3'])\n"),
])
def test_setup_install_requires_is_production(tmp_path: Path, bill: Any,
                                              manifest: str, text: str) -> None:
    proj = _requests(tmp_path / "requests")
    (proj / "pyproject.toml").unlink()
    (proj / manifest).write_text(text, encoding="utf-8")
    b = bill(proj)
    wheel = next(c for c in b.components if c["name"] == "wheel")
    assert scope(wheel) == "excluded"
