"""Copied libraries and the version their own files state (#476).

The list is ``sbom/data/copied_libraries.yaml``: per library the files that
mark a copy, the places its version stands, the known deviations. A copy in
the tree becomes a component with that version and where it was read
(``version-source``: "from header cJSON/cJSON.h:82-84"); without a readable
version it stays a component without one, and says so. A version from a file
is the file's, not necessarily the release's: the run says it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from jochwacht_sbom.core import tree

__all__ = ["FILE_VERSION_NOTE", "Library", "component", "libraries", "match", "origin",
           "read_version"]

_LIST = Path(__file__).parent / "data" / "copied_libraries.yaml"

#: What the customer reads about a version taken from a copied file.
FILE_VERSION_NOTE = "version as the file states it; may differ from the release"
NO_VERSION = "no version in the copied files"

_SIZE_LIMIT = 2_000_000   # sqlite3.h is 0.6 MB; a version file is never larger


@dataclass(frozen=True)
class Library:
    name: str
    purl: str
    detect: tuple[str, ...]
    version: tuple[dict[str, Any], ...]
    deviations: str


@lru_cache(maxsize=1)
def libraries() -> tuple[Library, ...]:
    doc = yaml.safe_load(_LIST.read_text(encoding="utf-8")) or {}
    return tuple(Library(
        name=str(lib["name"]), purl=str(lib["purl"]),
        detect=tuple(str(f) for f in lib["detect"]),
        version=tuple(lib.get("version") or ()),
        deviations=str(lib.get("deviations", "")),
    ) for lib in doc.get("libraries", []))


def match(folder: Path) -> Library | None:
    """The library *folder* is a copy of, if any."""
    for lib in libraries():
        if any(tree.is_file(folder / f) for f in lib.detect):
            return lib
    return None


def _lines(path: Path) -> list[str] | None:
    try:
        if not tree.is_file(path) or path.stat().st_size > _SIZE_LIMIT:
            return None
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None


def _define(lines: list[str], macro: str) -> tuple[str, int] | None:
    pattern = re.compile(rf"^\s*#\s*define\s+{re.escape(macro)}\s+(.+?)\s*(?:/[/*].*)?$")
    for number, line in enumerate(lines, 1):
        found = pattern.match(line)
        if found:
            return found.group(1), number
    return None


def _number(value: str) -> str:
    """``1``, ``(2U)``, ``0x10`` stays unread: digits only."""
    bare = value.strip().strip("()").rstrip("uUlL")
    return bare if bare.isdigit() else ""


def _span(numbers: list[int]) -> str:
    low, high = min(numbers), max(numbers)
    return f"{low}" if low == high else f"{low}-{high}"


def _parts(folder: Path, spec: dict[str, Any]) -> tuple[str, str, str] | None:
    lines = _lines(folder / spec["file"])
    if lines is None:
        return None
    values, numbers = [], []
    for macro in spec["macros"]:
        hit = _define(lines, macro)
        if hit is None or not _number(hit[0]):
            return None
        values.append(_number(hit[0]))
        numbers.append(hit[1])
    version = ".".join(values)
    rc_note = ""
    if spec.get("rc"):
        hit = _define(lines, spec["rc"])
        if hit is not None:
            numbers.append(hit[1])
            raw = hit[0].strip("()")
            rc = "255" if raw == "LWIP_RC_RELEASE" else "0" \
                if raw == "LWIP_RC_DEVELOPMENT" else _number(raw)
            if rc == "0":
                rc_note = "the file marks it a development state (RC 0)"
            elif rc and rc != "255":
                version += f"rc{rc}"
    return version, f"{spec['file']}:{_span(numbers)}", rc_note


def _string(folder: Path, spec: dict[str, Any]) -> tuple[str, str, str] | None:
    lines = _lines(folder / spec["file"])
    hit = _define(lines, spec["macro"]) if lines is not None else None
    if hit is None:
        return None
    found = re.fullmatch(r'"([0-9][0-9A-Za-z.+-]*)"', hit[0])
    return (found.group(1), f"{spec['file']}:{hit[1]}", "") if found else None


def _cmake(folder: Path, spec: dict[str, Any]) -> tuple[str, str, str] | None:
    lines = _lines(folder / spec["file"])
    if lines is None:
        return None
    values, numbers = [], []
    for var in spec["vars"]:
        pattern = re.compile(rf'^\s*set\s*\(\s*{re.escape(var)}\s+"?(\d+)"?\s*\)', re.I)
        hit = next(((m.group(1), n) for n, line in enumerate(lines, 1)
                    if (m := pattern.match(line))), None)
        if hit is None:
            return None
        values.append(hit[0])
        numbers.append(hit[1])
    return ".".join(values), f"{spec['file']}:{_span(numbers)}", ""


def _files(folder: Path, names: list[str]) -> tuple[str, str, str] | None:
    values = []
    for name in names:
        lines = _lines(folder / name)
        value = lines[0].strip() if lines else ""
        if not value.isdigit():
            return None
        values.append(value)
    return ".".join(values), ", ".join(f"{n}:1" for n in names), ""


def _key(folder: Path, spec: dict[str, Any]) -> tuple[str, str, str] | None:
    lines = _lines(folder / spec["file"])
    for number, line in enumerate(lines or [], 1):
        key, sep, value = line.partition("=")
        if sep and key.strip() == spec["key"] and re.fullmatch(r"\d[0-9A-Za-z.+-]*",
                                                              value.strip()):
            return value.strip(), f"{spec['file']}:{number}", ""
    return None


_READERS = {"parts": _parts, "string": _string, "cmake": _cmake, "files": _files,
            "key": _key}


def read_version(folder: Path, lib: Library) -> tuple[str, str, str]:
    """(version, ``file:line`` relative to *folder*, note) from the first
    place of the list that gives one; ("", "", "") if none does."""
    for place in lib.version:
        [(form, spec)] = place.items()
        found = _READERS[form](folder, spec)
        if found:
            return found
    return "", "", ""


def origin(where: str, base: str) -> str:
    places = ", ".join(f"{base}/{w}" if base not in ("", ".") else w
                       for w in where.split(", "))
    kind = "header" if all(p.split(":")[0].endswith(".h") for p in places.split(", ")) \
        else "file"
    return f"from {kind} {places}"


def component(folder: Path, root: Path, lib: Library) -> Any:
    """The copy in *folder* as a component of the bill."""
    from jochwacht_sbom.sbom.scanner import Dependency

    try:
        base = folder.relative_to(root).as_posix()
    except ValueError:
        base = folder.name
    version, where, note = read_version(folder, lib)
    props = {"copied-source": base or "."}
    if version:
        props["version-source"] = origin(where, base)
        props["version-note"] = FILE_VERSION_NOTE
        if note:
            props["version-rc"] = note
    else:
        props["version-source"] = NO_VERSION
    return Dependency(
        name=lib.name, version=version, ecosystem="generic",
        purl=lib.purl + (f"@{version}" if version else ""),
        properties=props,
    )
