"""What a configured CMake build folder says beyond its cache (#703, S5).

Measured 08.12.2026 on libwebsockets 5154ecd (cmake 3.28.3):

- The build records every CMake file it READ: the Makefile generator in
  ``CMakeFiles/Makefile.cmake`` (``set(CMAKE_MAKEFILE_DEPENDS ...)``), Ninja
  in ``build.ninja`` (``build build.ninja: RERUN_CMAKE | ...``). libwebsockets
  pulls folders in with its own macro, not add_subdirectory; with
  LWS_WITH_LIBEVENT off, ``lib/event-libs/libevent/CMakeLists.txt`` is not in
  that list, so its find_library(event) is not in the build. A file the list
  does not name was not read by this build.
- The list names absolute paths of the folder CMake was run in. A build
  folder copied, or sources mounted elsewhere in CI, would match nothing:
  the paths are taken relative to the source folder the cache records
  (``CMAKE_HOME_DIRECTORY``) and placed onto the folder the sources are in
  now (:func:`anchor`). They are read in the form CMake wrote them (``/...``
  or ``C:/...``) on every platform: on Windows a Linux path has no drive and
  counted as relative, nothing was placed, and every file was "not read".
  A list that places nothing says nothing.
- A cross build says so in ``CMakeFiles/<version>/CMakeSystem.cmake``:
  ``set(CMAKE_CROSSCOMPILING "TRUE")``. Then nothing of the machine the tool
  runs on describes the product: no host pkg-config, no host package.

Shared with the collector through ci/sync-twin.py: no suite-only code.
"""

from __future__ import annotations

import re
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath

from jochwacht_sbom.core import tree
from jochwacht_sbom.core.file_limit import too_large

_MAKE_DEPENDS = re.compile(r"set\(CMAKE_MAKEFILE_DEPENDS\s(.*?)\)", re.S)
_NINJA_RERUN = re.compile(r"^build build\.ninja: RERUN_CMAKE \|(.*)$", re.M)
_CROSS = re.compile(r'set\(CMAKE_CROSSCOMPILING\s+"?TRUE"?\)', re.I)
_DRIVE = re.compile(r"^[A-Za-z]:[/\\]")


def _written(path: str) -> PurePath:
    """*path* in the form CMake wrote it, whatever the platform reading it."""
    return PureWindowsPath(path) if _DRIVE.match(path) else PurePosixPath(path)


def _text(path: Path) -> str:
    if not tree.is_file(path) or not tree.readable(path) or too_large(path):
        return ""
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _ninja_paths(line: str) -> list[str]:
    """Ninja's escaped list: ``$ `` is a space, ``$:`` a colon, ``$$`` a $."""
    out: list[str] = []
    word = ""
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "$" and i + 1 < len(line):
            word += line[i + 1]
            i += 2
            continue
        if ch == " ":
            if word:
                out.append(word)
            word = ""
        else:
            word += ch
        i += 1
    if word:
        out.append(word)
    return out


def files_read(build: Path, home: str) -> tuple[set[str] | None, str]:
    """``(paths relative to the recorded source folder *home* of the CMake
    files the build read, the file saying so relative to *build*)``, or
    ``(None, "")`` when it does not say. Files outside *home* (CMake's own
    modules) are left out."""
    make = _text(build / "CMakeFiles" / "Makefile.cmake")
    m = _MAKE_DEPENDS.search(make) if make else None
    if m:
        names = [w.strip().strip('"') for w in m.group(1).split("\n")]
        where = "CMakeFiles/Makefile.cmake"
    else:
        n = _NINJA_RERUN.search(_text(build / "build.ninja"))
        if not n:
            return None, ""
        names, where = _ninja_paths(n.group(1).strip()), "build.ninja"
    read: set[str] = set()
    base = _written(home)
    for name in names:
        path = _written(name)
        if not name or not path.is_absolute() or type(path) is not type(base):
            continue   # CMake writes absolute paths; a relative one is not placed
        try:
            read.add(path.relative_to(base).as_posix())
        except ValueError:
            continue
    # #703: a list placing nothing (not even the top CMakeLists.txt) says nothing
    return (read, where) if read else (None, "")


def anchor(build: Path, home: str, top: Path) -> Path:
    """The folder the sources are in now: the recorded *home* when it is
    inside *top*, else the nearest folder above *build* (up to *top*) that
    holds a CMakeLists.txt, else *top*."""
    recorded = Path(home)
    if home and tree.is_dir(recorded) and tree.inside(recorded, top):
        return recorded.resolve()
    here = build.resolve()
    while here != top and top in here.parents:
        here = here.parent
        if tree.is_file(here / "CMakeLists.txt"):
            return here
    return top


def is_cross(build: Path) -> bool:
    """Did CMake configure *build* for another machine (CMakeSystem.cmake)?"""
    folder = build / "CMakeFiles"
    if not tree.is_dir(folder):
        return False
    return any(_CROSS.search(_text(system))
               for system in sorted(folder.glob("*/CMakeSystem.cmake")))


__all__ = ["anchor", "files_read", "is_cross"]
