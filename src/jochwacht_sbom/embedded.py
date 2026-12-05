"""Code a project embeds without a package manager, and that this collector
does not read yet (#470).

A git submodule, a ``FetchContent_Populate`` or ``ExternalProject_Add`` that
downloads, a west ``import:``, a copied library (sbom/data/
copied_libraries.yaml) and a ``vendor/`` folder are each named, with kind and
place, so the bill is never taken as complete while they are missing. The
walk follows the dependency scan: hidden folders and build output are left
out, ``.jochwachtignore`` is honoured, the same depth. Reading them is the
work of #471 to #476; this module only finds them.
"""

from __future__ import annotations

import configparser
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from jochwacht_sbom.core import tree
from jochwacht_sbom.core.file_limit import too_large

_LIBRARIES = Path(__file__).parent / "sbom" / "data" / "copied_libraries.yaml"

#: A call that fetches code: its arguments name where from.
_FETCH_CALL = re.compile(r"\b(FetchContent_Populate|ExternalProject_Add)\s*\(", re.IGNORECASE)
_FETCH_SOURCE = re.compile(r"\b(GIT_REPOSITORY|GIT_TAG|URL|SVN_REPOSITORY|HG_REPOSITORY)\b")


@lru_cache(maxsize=1)
def copied_libraries() -> tuple[tuple[str, tuple[str, ...]], ...]:
    """(name, detect files) of every library in the list."""
    doc = yaml.safe_load(_LIBRARIES.read_text(encoding="utf-8")) or {}
    return tuple((str(lib["name"]), tuple(str(f) for f in lib["detect"]))
                 for lib in doc.get("libraries", []))


def _rel(entry: Path, root: Path) -> str:
    try:
        return entry.relative_to(root).as_posix() or "."
    except ValueError:
        return entry.name


def _text(file: Path) -> str | None:
    if too_large(file) or not tree.readable(file):
        return None
    try:
        return file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _submodules(gitmodules: Path) -> list[str]:
    """The ``path`` of every submodule in a ``.gitmodules``."""
    text = _text(gitmodules)
    if text is None:
        return []
    parser = configparser.RawConfigParser(strict=False)
    try:
        parser.read_string(text)
    except configparser.Error:
        return []
    return [parser.get(s, "path").strip().strip("/") for s in parser.sections()
            if s.startswith("submodule") and parser.has_option(s, "path")]


def _pinned_commits(folder: Path, gitmodules: Path) -> set[str]:
    """The submodule paths whose pinned commit the project's git names."""
    from jochwacht_sbom.sbom.submodules import pinned, read_gitmodules

    try:
        subs = read_gitmodules(gitmodules)
    except (OSError, configparser.Error):
        return set()
    return {s.path for s in pinned(folder, subs) if s.commit}


def _fetches(cmake_file: Path) -> list[tuple[str, str]]:
    """(command, name as written) of every FetchContent_Populate and
    ExternalProject_Add that names a source (a repository, tag or URL); the
    short ``FetchContent_Populate(name)`` after a declaration is no fetch."""
    from jochwacht_sbom.analyzer.parsers.cmake import _block
    from jochwacht_sbom.sbom.project_identity import cmake_code

    text = _text(cmake_file)
    if text is None:
        return []
    code = cmake_code(text, keep_strings=True)
    out: list[tuple[str, str]] = []
    for m in _FETCH_CALL.finditer(code):
        args = _block(code, m.end())
        if not args or not _FETCH_SOURCE.search(args):
            continue
        name = args.split()[0] if args.split() else ""
        out.append((m.group(1), name))
    return out


def _west_imports(west_yml: Path) -> list[str]:
    """``<project>: a, b`` (the allow-list) or ``<project>`` of every
    project with an ``import:``."""
    text = _text(west_yml)
    if text is None:
        return []
    try:
        doc: Any = yaml.safe_load(text)
    except yaml.YAMLError:
        return []
    projects = ((doc or {}).get("manifest") or {}).get("projects") or [] \
        if isinstance(doc, dict) else []
    out: list[str] = []
    for project in projects:
        if not isinstance(project, dict) or not project.get("import"):
            continue
        name = str(project.get("name", "?"))
        chosen = project["import"].get("name-allowlist") \
            if isinstance(project["import"], dict) else None
        if isinstance(chosen, str):
            chosen = [chosen]
        out.append(f"{name}: {', '.join(str(c) for c in chosen)}" if chosen else name)
    return out


def _vendor_is_read_or_own(vendor: Path, parent: Path) -> bool:
    """Go reads vendor/ through vendor/modules.txt, composer through
    composer.lock; Zephyr's ``boards/<vendor>/<board>/board.yml`` is the
    project's own board (zephyr-example-application)."""
    if tree.is_file(vendor / "modules.txt") or tree.is_file(parent / "composer.json"):
        return True
    return any(tree.is_file(board / "board.yml") for board in tree.entries(vendor)
               if tree.is_dir(board))


def find_embedded(path: Path, *, max_depth: int = 5) -> list[str]:
    """What *path* embeds without a package manager and this collector does
    not read, each as ``<kind> <place> (<what is missing>)``."""
    from jochwacht_sbom.sbom.scanner import (
        DEFAULT_EXCLUDE_DIRS,
        _is_ignored,
        load_ignore_patterns,
    )

    patterns = load_ignore_patterns(path)
    top = path.resolve()
    found: list[str] = []
    seen: set[Path] = set()
    #: Submodule paths relative to *path*: a checked-out submodule is named
    #: once, as such, not again as a copy or for what is inside it.
    modules: set[str] = set()

    def note(item: str) -> None:
        if item not in found:  # one call in both branches of an if is one fetch
            found.append(item)

    def walk(folder: Path, depth: int) -> None:
        try:
            here = folder.resolve()
        except (OSError, RuntimeError):
            return
        if here in seen:
            return
        seen.add(here)
        if folder != path:
            for name, detect in copied_libraries():
                if any(tree.is_file(folder / f) for f in detect):
                    note(f"copied source {_rel(folder, path)} ({name}, version unknown)")
                    return  # the library's own folders are the library
        entries = tree.entries(folder)
        for entry in entries:
            if entry.name == ".gitmodules" and tree.is_file(entry):
                known = _pinned_commits(folder, entry)
                for sub in _submodules(entry):
                    modules.add(_rel(folder / sub, path))
                    if sub not in known:
                        # #471 reads a submodule with its commit; without git
                        # or outside a git work tree the commit is unknown
                        note(f"submodule {_rel(folder / sub, path)} (pinned commit unknown)")
        for entry in entries:
            if not tree.inside(entry, top):
                continue
            name = entry.name
            rel = _rel(entry, path)
            if tree.is_file(entry):
                if name == "CMakeLists.txt" or name.endswith(".cmake"):
                    for command, called in _fetches(entry):
                        note(f"CMake {command} {called} in {rel} (not read)")
                elif name == "west.yml":
                    for imported in _west_imports(entry):
                        note(f"west import {imported} in {rel} (not followed)")
                continue
            if not tree.is_dir(entry) or name.startswith("."):
                continue
            if rel in modules:
                continue
            if name == "vendor":
                if not _vendor_is_read_or_own(entry, folder):
                    note(f"vendor {rel}/ (not searched)")
                continue
            if name in DEFAULT_EXCLUDE_DIRS or depth >= max_depth:
                continue
            if _is_ignored(rel, name, patterns):
                continue
            walk(entry, depth + 1)

    walk(path, 0)
    return found
