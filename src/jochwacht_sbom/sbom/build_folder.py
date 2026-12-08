"""Reading the build folder: the one state "not in the build" and the evidence
of a version (Gitea #700, S2 of the epic "Sammler verbessern" #706).

A customer who runs the tool after the build in CI has a build folder beside
the sources. What it states is what was built: a version the build resolved,
and a component of the source tree the build did not take. Both are written
the same way by every reader of a build folder (CMakeCache.txt now; Meson,
vcpkg, config.log in S3-S6), so there are not three variants of "not in the
build":

- **Evidence of a version**: the property ``jochwacht:evidence:version``, the
  file and the entry the version was read from
  (``build/CMakeCache.txt: FIND_PACKAGE_MESSAGE_DETAILS_OpenSSL``), beside
  ``jochwacht:evidence:license`` of the build's licences.
- **Not in the build**: a component the source tree names and the build did
  not find or use. It stays in the bill with scope ``excluded``, the reason
  ``not in the build: <why>`` and the property ``jochwacht:not-in-build``, the
  file that states it. It is no gap: nothing of it ships.

Which build folder: by default every one found inside the scanned folder (a
folder holding CMakeCache.txt). ``--build-dir`` names one, also outside the
scanned folder: the customer's own choice. Its path never enters the bill
(``<--build-dir>/CMakeCache.txt``). Without a build folder nothing of this
is written: the bill is byte-identical to one without this module.

Shared with the collector through ci/sync-twin.py: no suite-only code.
"""

from __future__ import annotations

from pathlib import Path

#: The property of the evidence of a version (key under ``jochwacht:``).
EVIDENCE_VERSION = "evidence:version"
#: The property of a component the build did not take (key under ``jochwacht:``).
NOT_IN_BUILD = "not-in-build"
#: The start of the scope reason of such a component.
NOT_IN_BUILD_REASON = "not in the build"

#: Files that make a folder a build folder this tool reads (S3-S6 add theirs):
#: CMake's cache, Meson's introspection of a configured build (#701), the log
#: of a configure run (#704).
BUILD_FILES = ("CMakeCache.txt", "meson-info/intro-dependencies.json", "config.log")


def not_in_build_reason(why: str) -> str:
    """The scope reason of a component the build did not take."""
    return f"{NOT_IN_BUILD_REASON}: {why}"


def is_not_in_build(scope_reason: str) -> bool:
    return scope_reason.startswith(NOT_IN_BUILD_REASON + ":")


def build_files_in(folder: Path) -> list[Path]:
    """The build files this tool reads directly in *folder* (a build folder
    given with ``--build-dir``); [] when it holds none."""
    return [folder / name for name in BUILD_FILES if (folder / name).is_file()]


def cmake_cache(folder: Path | None) -> tuple[Path | None, str]:
    """``(CMakeCache.txt, "")`` of a build folder given with ``--build-dir``;
    ``(None, "")`` for one of another build system (Meson), ``(None, why)``
    when it is not one this tool reads."""
    if folder is None:
        return None, ""
    if not folder.is_dir():
        return None, "--build-dir is not a folder"
    files = build_files_in(folder)
    if not files:
        return None, ("--build-dir holds no build file this tool reads ("
                      + ", ".join(BUILD_FILES) + ")")
    return (files[0] if files[0].name == "CMakeCache.txt" else None), ""


__all__ = ["BUILD_FILES", "EVIDENCE_VERSION", "NOT_IN_BUILD", "NOT_IN_BUILD_REASON",
           "build_files_in", "cmake_cache", "is_not_in_build", "not_in_build_reason"]
