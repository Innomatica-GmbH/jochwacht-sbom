"""What a configured Meson build found (Gitea #701, S3 of epic #706).

``meson setup`` writes ``<build>/meson-info/``. Measured 08.12.2026 on
harfbuzz 65d87e6 and json-glib d7dac63 (meson 1.3.2):

- ``intro-dependencies.json`` lists every dependency the build FOUND, with
  the version it found (``freetype2 26.1.20``, ``glib-2.0 2.80.0``). One it
  did not find is not in it: harfbuzz names chafa, glew, glfw3 in its
  ``meson.build`` and the build found none of them.
- Entries of type ``internal`` are ``declare_dependency()`` objects with a
  generated name (``dep138392092133952``): the project's own, or a
  subproject used as fallback. ``threads`` and ``m`` have the version
  ``unknown``: found, without a version.
- A dependency served by a subproject (``--force-fallback-for=zlib``) is
  only such an internal entry; ``intro-projectinfo.json`` names the
  subproject and its version (``zlib 1.3.2``), the wrap's ``[provide]``
  which dependency it serves.

So a dependency the sources name is, in a configured build: found (with the
version, or without when Meson has none), served by a subproject (its
version), or not found: "not in the build" (build_folder.py). When the build
uses a subproject whose provisions are not known, a missing name is not
decided: nothing is guessed. Several build folders: found in any is found,
a version only when they agree, not in the build only when in none.

Shared with the collector through ci/sync-twin.py: no suite-only code.
"""

from __future__ import annotations

import configparser
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from jochwacht_sbom.core import tree
from jochwacht_sbom.core.file_limit import too_large

INFO = "meson-info"
DEPS = "intro-dependencies.json"
PROJECT = "intro-projectinfo.json"
#: Versions Meson writes when it has none.
_NO_VERSION = frozenset({"", "unknown", "undefined"})
_SKIP = frozenset({"node_modules", "__pycache__", "target", "vendor", "subprojects"})

FOUND, ABSENT, OPEN = "found", "absent", ""
#: The reason of a dependency the configured build did not find.
NOT_FOUND = "the configured Meson build did not find it"
#: ``meson.override_dependency('harfbuzz-subset', ...)``: the project's own library
_OVERRIDE = re.compile(r"""override_dependency\(\s*['"]([^'"]+)['"]""")


@dataclass
class MesonBuild:
    """One configured Meson build folder."""

    label: str                       # "build", "<--build-dir>"
    #: lower-case name -> (name, version or "") of what the build found
    found: dict[str, tuple[str, str]] = field(default_factory=dict)
    #: subproject used -> its version or ""
    subprojects: dict[str, str] = field(default_factory=dict)
    #: lower-case dependency name -> the subproject whose wrap provides it
    provides: dict[str, str] = field(default_factory=dict)
    #: a used subproject whose provisions are not known
    unmapped: bool = False

    @property
    def file(self) -> str:
        return f"{self.label}/{INFO}/{DEPS}"

    def decide(self, name: str) -> tuple[str, str, str]:
        """``(FOUND, version, evidence)``, ``(ABSENT, "", file)`` or
        ``(OPEN, "", "")`` for a dependency the sources name."""
        key = name.lower()
        if key in self.found:
            version = self.found[key][1]
            return FOUND, version, f"{self.file}: {self.found[key][0]}" if version else ""
        sub = self.provides.get(key) or (key if key in self.subprojects else "")
        if sub in self.subprojects:
            version = self.subprojects[sub]
            evidence = f"{self.label}/{INFO}/{PROJECT}: subproject {sub}" if version else ""
            return FOUND, version, evidence
        if self.unmapped:
            return OPEN, "", ""
        return ABSENT, "", self.file


def decide(builds: list[MesonBuild], name: str) -> tuple[str, str, str]:
    """The decision of all build folders together (see the module text)."""
    answers = [b.decide(name) for b in builds]
    found = [a for a in answers if a[0] == FOUND]
    if found:
        versions = {a[1] for a in found}
        if len(versions) == 1 and "" not in versions:
            return FOUND, found[0][1], "; ".join(a[2] for a in found)
        return FOUND, "", ""
    if answers and all(a[0] == ABSENT for a in answers):
        return ABSENT, "", ", ".join(a[2] for a in answers)
    return OPEN, "", ""


def _json(path: Path) -> object:
    if not tree.is_file(path) or not tree.readable(path) or too_large(path):
        return None
    try:   # a customer's file: deep nesting is no crash (test_json_readers_guard)
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError, RecursionError):
        return None


def _provides(source: Path) -> tuple[dict[str, str], set[str]]:
    """What the wraps in ``<source>/subprojects`` provide (a wrap provides its
    own name too), and the wraps."""
    provides: dict[str, str] = {}
    wraps: set[str] = set()
    folder = source / "subprojects"
    if not tree.is_dir(folder):
        return provides, wraps
    for wrap in sorted(folder.glob("*.wrap")):
        parser = configparser.ConfigParser(interpolation=None, strict=False)
        try:
            parser.read_string(wrap.read_text(encoding="utf-8", errors="replace"))
        except (OSError, configparser.Error):
            continue
        wraps.add(wrap.stem)
        provides.setdefault(wrap.stem.lower(), wrap.stem)
        if not parser.has_section("provide"):
            continue
        for key, value in parser.items("provide"):
            names = [n.strip() for n in value.split(",")] if key == "dependency_names" \
                else [] if key == "program_names" else [key]
            for dep in names:
                if dep:
                    provides[dep.lower()] = wrap.stem
    return provides, wraps


def read_build(folder: Path, label: str, source: Path) -> MesonBuild | None:
    """The build in *folder* (holding ``meson-info``), or None."""
    deps = _json(folder / INFO / DEPS)
    if not isinstance(deps, list):
        return None
    build = MesonBuild(label=label)
    for entry in deps:
        if not isinstance(entry, dict) or entry.get("type") == "internal":
            continue
        name = str(entry.get("name") or "")
        version = str(entry.get("version") or "")
        if name:
            build.found[name.lower()] = (name, "" if version in _NO_VERSION else version)
    info = _json(folder / INFO / PROJECT)
    for sub in info.get("subprojects", []) if isinstance(info, dict) else []:
        if isinstance(sub, dict) and sub.get("name"):
            version = str(sub.get("version") or "")
            build.subprojects[str(sub["name"])] = "" if version in _NO_VERSION else version
    # the wraps of the project this build was configured from, when it lies
    # inside the scanned folder (meson-info.json names it)
    meta = _json(folder / INFO / "meson-info.json")
    where = meta.get("directories", {}).get("source", "") if isinstance(meta, dict) else ""
    if where and tree.is_dir(Path(where)) and tree.inside(Path(where), source.resolve()):
        source = Path(where)
    build.provides, _ = _provides(source)
    # a subproject used whose wrap provides nothing known: what it serves is open
    build.unmapped = any(sub not in build.provides.values() for sub in build.subprojects)
    return build


def read_meson_builds(
    root: Path, *, extra: Path | None = None, max_depth: int = tree.MAX_DEPTH,
) -> list[MesonBuild]:
    """Every configured Meson build folder inside *root*, and *extra* (a
    folder given with ``--build-dir``, labelled ``<--build-dir>``)."""
    top = root.resolve()
    builds: list[MesonBuild] = []
    seen: set[Path] = set()

    def walk(current: Path, depth: int) -> None:
        try:
            here = current.resolve()
        except (OSError, RuntimeError):
            return
        if here in seen or not tree.enterable(current):
            return
        seen.add(here)
        if tree.is_dir(current / INFO):
            # a build folder: read, never entered (its subprojects/ are builds
            # of the wraps, not the customer's sources)
            build = read_build(current, current.relative_to(root).as_posix() or ".", root)
            if build is not None:
                builds.append(build)
            return
        for entry in tree.entries(current):
            if (tree.is_dir(entry) and tree.inside(entry, top) and depth < max_depth
                    and not entry.name.startswith(".") and entry.name not in _SKIP):
                walk(entry, depth + 1)

    if tree.is_dir(root):
        walk(root, 0)
    if extra is not None and extra.resolve() not in seen:
        build = read_build(extra, "<--build-dir>", root)
        if build is not None:
            builds.append(build)
    return builds


def own_names(files: set[str]) -> set[str]:
    """Names the project provides itself (``meson.override_dependency``):
    never "not in the build" (harfbuzz-subset, harfbuzz-cairo, ...)."""
    names: set[str] = set()
    for file in files:
        path = Path(file)
        if not file or not tree.is_file(path) or too_large(path):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        names.update(m.group(1).lower() for m in _OVERRIDE.finditer(text))
    return names


def reconcile(deps: list[Any], root: Path, *, extra: Path | None = None) -> None:
    """Set what a configured Meson build says on the Meson dependencies the
    sources name (pipeline entries: ``name``, ``ecosystem``, ``source_file``,
    ``version``): ``in_build``, ``version`` with ``version_evidence``, or
    ``not_in_build`` (the file). Without a Meson build folder nothing."""
    meson = [d for d in deps if d.ecosystem == "meson"]
    builds = read_meson_builds(root, extra=extra) if meson else []
    if not builds:
        return
    own = own_names({d.source_file for d in meson})
    for dep in meson:
        if dep.name.lower() in own:
            continue
        state, version, evidence = decide(builds, dep.name)
        if state == FOUND:
            dep.in_build = True
            if version and not dep.version:
                dep.version, dep.version_evidence = version, evidence
        elif state == ABSENT:
            dep.not_in_build = evidence


__all__ = ["ABSENT", "FOUND", "NOT_FOUND", "OPEN", "MesonBuild", "decide", "own_names",
           "read_build", "read_meson_builds", "reconcile"]
