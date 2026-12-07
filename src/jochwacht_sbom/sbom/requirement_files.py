"""The pip requirements files of a folder and their role (#300, #511, #666).

Every ``requirements*.txt`` and every ``*.txt`` of a folder ``requirements/``
is an entry (#300, coordination 04.12.2026). Its name gives the role: a file
named as development material (``requirements-dev.txt``, ``dev.txt``) gives
excluded components, but only when production stands beside it; unknown is
not "dev". Production beside is a requirements file not named as
development material, or a manifest that states what the project installs
(#666): ``[project].dependencies`` or Poetry's dependencies in
``pyproject.toml``, ``install_requires`` in ``setup.cfg`` or ``setup.py``.
"""

from __future__ import annotations

import configparser
import re
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

from jochwacht_sbom.core import tree
from jochwacht_sbom.core.file_limit import too_large
from jochwacht_sbom.sbom.dev_scope import is_dev_group

#: ``-r FILE`` / ``--requirement FILE``: a file pip reads as part of this one.
INCLUDE = re.compile(r"^(?:-r|--requirement)(?:\s*=\s*|\s+)(\S+)$")
#: ``-c FILE`` / ``--constraint FILE``: a file that only pins versions.
CONSTRAINT = re.compile(r"^(?:-c|--constraint)(?:\s*=\s*|\s+)(\S+)$")
_ENTRY = re.compile(r"requirements[-_.].+\.txt", re.IGNORECASE)
_SETUP_PY_REQUIRES = re.compile(r"\binstall_requires\s*=\s*(?!\[\s*\])\S")


class RequirementFiles:
    """Which requirements files a folder has and what each of them is."""

    @staticmethod
    def is_dev_file(file_name: str) -> bool:
        """Whether a requirements file's name says development material:
        ``dev.txt``, ``requirements-test.txt``, ``requirements_docs.txt`` yes;
        ``base.txt``, ``requirements.txt``, ``requirements_all.txt`` no."""
        stem = file_name.rsplit(".", 1)[0].lower()
        stem = re.sub(r"^requirements[-_.]?", "", stem)
        stem = re.sub(r"pre[-_.]?commit", "precommit", stem)  # requirements_test_pre_commit
        parts = [p for p in re.split(r"[-_.\s]+", stem) if p]
        return bool(parts) and (is_dev_group(stem) or all(
            p == "precommit" or is_dev_group(p) for p in parts))

    @staticmethod
    def mark_dev(deps: list[Any], file_name: str) -> None:
        """Mark what a requirements file named as development material gives."""
        for dep in deps:
            if dep.scope != "excluded":
                dep.scope = "excluded"
                dep.scope_reason = f"requirements file '{file_name}'"

    @staticmethod
    def entries(folder: Path) -> list[Path]:
        """The requirements files of *folder* besides ``requirements.txt``:
        ``requirements_all.txt``, ``requirements-dev.txt`` …, and every
        ``*.txt`` of a folder named ``requirements``."""
        out: list[Path] = []
        for entry in tree.entries(folder):
            name = entry.name
            if name == "requirements.txt" or not name.lower().endswith(".txt"):
                continue
            if (_ENTRY.fullmatch(name) or folder.name == "requirements") \
                    and tree.is_file(entry):
                out.append(entry)
        return out

    @staticmethod
    def constraints(folder: Path, entries: list[Path],
                    lines: Callable[[str], list[str]]) -> set[Path]:
        """The entries that are constraints files (#511): named so
        (``requirements-constraints.txt``, ``constraints-3.11.txt``), or named
        by a ``-c`` of a requirements file here and by no ``-r``. *lines*
        gives the logical lines of a requirements file."""
        if not entries:
            return set()
        named = {e for e in entries if re.search(r"(^|[-_.])constraints?($|[-_.])",
                                                 e.name.rsplit(".", 1)[0].lower())}
        pinned: set[Path] = set()
        included: set[Path] = set()
        for f in [*entries, folder / "requirements.txt"]:
            if not tree.is_file(f) or too_large(f):
                continue
            try:
                text = f.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for line in lines(text):
                for rx, into in ((CONSTRAINT, pinned), (INCLUDE, included)):
                    m = rx.match(line.strip())
                    if m:
                        into.add((f.parent / m.group(1)).resolve())
        by_link = {e for e in entries
                   if e.resolve() in pinned and e.resolve() not in included}
        return named | by_link

    @classmethod
    def production_beside(cls, folder: Path, entries: list[Path],
                          ignored: Callable[[Path], bool]) -> bool:
        """Whether production stands beside the *entries* of *folder*: a
        requirements file not named as development material, or a manifest
        that states what the project installs (#666: requests has only
        pyproject.toml beside requirements-dev.txt). For a folder
        ``requirements/`` its parent counts as beside."""
        family = [*entries, folder / "requirements.txt"]
        places = [folder]
        if folder.name == "requirements":
            family += [folder.parent / "requirements.txt", *cls.entries(folder.parent)]
            places.append(folder.parent)
        if any(f.is_file() and not cls.is_dev_file(f.name) and not ignored(f)
               for f in family):
            return True
        return any(cls.states_production(place, ignored) for place in places)

    @staticmethod
    def states_production(folder: Path, ignored: Callable[[Path], bool]) -> bool:
        """Whether a manifest of *folder* names what the project installs."""
        pyproject = folder / "pyproject.toml"
        if tree.is_file(pyproject) and not ignored(pyproject) and not too_large(pyproject):
            try:
                data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
                data = {}
            project = data.get("project")
            if isinstance(project, dict) and project.get("dependencies"):
                return True
            poetry = data.get("tool", {}).get("poetry", {}) if isinstance(
                data.get("tool"), dict) else {}
            deps = poetry.get("dependencies") if isinstance(poetry, dict) else None
            if isinstance(deps, dict) and any(k.lower() != "python" for k in deps):
                return True
        setup_cfg = folder / "setup.cfg"
        if tree.is_file(setup_cfg) and not ignored(setup_cfg) and not too_large(setup_cfg):
            parser = configparser.ConfigParser(interpolation=None)
            try:
                parser.read_string(setup_cfg.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, configparser.Error):
                parser = configparser.ConfigParser()
            if parser.get("options", "install_requires", fallback="").strip():
                return True
        setup_py = folder / "setup.py"
        if tree.is_file(setup_py) and not ignored(setup_py) and not too_large(setup_py):
            try:
                text = setup_py.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return False
            return bool(_SETUP_PY_REQUIRES.search(text))
        return False
