"""Code a project embeds without a package manager (#470), and the copied
libraries this collector reads (#476).

A git submodule whose pinned commit is unknown (#471 reads the others), a
west ``import:`` that is not followed (#472 follows the others) and a
``vendor/`` folder are each named, with kind and place, so the bill is never
taken as complete while they are missing. A copied library of the list
(sbom/data/copied_libraries.yaml) is a component with the version its files
state (sbom/copied.py); ``vendor/`` is searched for those copies only. The
walk follows the dependency scan: hidden folders and build output are left
out, ``.jochwachtignore`` is honoured, the same depth.
"""

from __future__ import annotations

import configparser
from pathlib import Path
from typing import Any

from jochwacht_sbom.core import tree
from jochwacht_sbom.core.file_limit import too_large

_LIBRARIES = Path(__file__).parent / "sbom" / "data" / "copied_libraries.yaml"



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


def _west_imports(west_yml: Path, root: Path) -> list[tuple[str, str]]:
    """``(<project>: a, b, why)`` for every import of *west_yml* that is not
    followed (#472 follows it inside a west workspace in the scanned folder)."""
    from jochwacht_sbom.sbom.west import west_imports

    return [(f"{imp.project}: {', '.join(imp.chosen)}" if imp.chosen else imp.project,
             imp.why_not)
            for imp in west_imports(west_yml, root) if imp.manifest is None]


def _vendor_is_read_or_own(vendor: Path, parent: Path) -> bool:
    """Go reads vendor/ through vendor/modules.txt, composer through
    composer.lock; Zephyr's ``boards/<vendor>/<board>/board.yml`` is the
    project's own board (zephyr-example-application)."""
    if tree.is_file(vendor / "modules.txt") or tree.is_file(parent / "composer.json"):
        return True
    return any(tree.is_file(board / "board.yml") for board in tree.entries(vendor)
               if tree.is_dir(board))


def find_embedded(path: Path, *, max_depth: int = tree.MAX_DEPTH) -> list[str]:
    """What *path* embeds without a package manager and this collector does
    not read, each as ``<kind> <place> (<what is missing>)``."""
    return _survey(path, max_depth)[0]


def copied_components(path: Path, *, max_depth: int = tree.MAX_DEPTH) -> list[Any]:
    """The copied libraries of the list in *path* as components (#476),
    with the version their files state."""
    from jochwacht_sbom.sbom import copied
    from jochwacht_sbom.sbom.scanner import material_folder, material_reason, project_roots

    root = path.resolve()
    roots = project_roots(path)
    out = []
    for folder, lib in _survey(path, max_depth)[1]:
        dep = copied.component(folder, root, lib)
        # Every component carries a scope (Befund 81), a copy too: under
        # test/example material (coz benchmarks/sqlite) excluded with the
        # folder that decided it, as the walk marks what it finds (#487);
        # otherwise the conservative "required".
        where = material_folder(folder, path, roots)
        if where:
            dep.scope = "excluded"
            dep.scope_reason = material_reason(where)
            dep.properties["excluded-folder"] = where
        else:
            dep.scope = "required"
        out.append(dep)
    return out


def _survey(path: Path, max_depth: int) -> tuple[list[str], list[tuple[Path, Any]]]:
    """One walk: the notes of what is not read, and the copies found."""
    from jochwacht_sbom.sbom import copied
    from jochwacht_sbom.sbom.scanner import (
        DEFAULT_EXCLUDE_DIRS,
        _is_ignored,
        load_ignore_patterns,
    )

    patterns = load_ignore_patterns(path)
    top = path.resolve()
    found: list[str] = []
    copies: list[tuple[Path, Any]] = []
    seen: set[Path] = set()
    #: Submodule paths relative to *path*: a checked-out submodule is named
    #: once, as such, not again as a copy or for what is inside it.
    modules: set[str] = set()

    def note(item: str) -> None:
        if item not in found:  # one call in both branches of an if is one fetch
            found.append(item)

    def walk(folder: Path, depth: int, copies_only: bool = False) -> None:
        try:
            here = folder.resolve()
        except (OSError, RuntimeError):
            return
        if here in seen:
            return
        seen.add(here)
        if folder != path:
            lib = copied.match(folder)
            if lib is not None:
                copies.append((folder.resolve(), lib))   # read since #476
                return  # the library's own folders are the library
        entries = tree.entries(folder)
        for entry in entries:
            if copies_only:
                break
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
                if name == "west.yml" and not copies_only:
                    for imported, why in _west_imports(entry, top):
                        note(f"west import {imported} in {rel} (not followed: {why})")
                continue
            if not tree.is_dir(entry) or name.startswith("."):
                continue
            if rel in modules:
                continue
            if name == "vendor" and not copies_only:
                if not _vendor_is_read_or_own(entry, folder):
                    # #476: searched for the listed copied libraries, its
                    # build files stay unread
                    note(f"vendor {rel}/ (only the known copied libraries are read)")
                    if depth < max_depth and not _is_ignored(rel, name, patterns):
                        walk(entry, depth + 1, copies_only=True)
                continue
            if name in DEFAULT_EXCLUDE_DIRS or depth >= max_depth:
                continue
            if _is_ignored(rel, name, patterns):
                continue
            walk(entry, depth + 1, copies_only)

    walk(path, 0)
    return found, copies
