"""Finding a Buildroot build in what the customer scans, and reading it.

The reading is the shared core (``sbom/build_files.py``, generated from the
suite by ci/sync-twin.py): Buildroot's own SBOM, the delivered files with
SHA-512 and their proven properties, images/, the creator URL. This file
only finds the build folders, inside the scanned path and nowhere else.
The writer onto CheckComponent and the call in the collector are suite-b's.

Order suite-c, coordination 13.11.2026 (collector 0.20).
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from jochwacht_sbom.sbom.build_files import BuildrootBuild, read_buildroot_build
from jochwacht_sbom.sbom.buildoutput import find_build_output
from jochwacht_sbom.sbom.buildroot_show_info import buildroot_make_dir

if TYPE_CHECKING:
    from pathlib import Path


def _inside(path: Path, root: Path) -> bool:
    try:
        return path.resolve(strict=True).is_relative_to(root.resolve(strict=True))
    except OSError:
        return False


def _build_root(legal_info: Path, scanned: Path) -> Path | None:
    """The folder to read for a legal-info/ that holds Buildroot's SBOM.

    An in-tree build (the Buildroot folder with .config and package/ around
    output/) gives that folder, so the creator URLs are found; otherwise
    output/ itself. Only inside the scanned path.
    """
    if not (legal_info / "buildroot.cdx.json").is_file():
        return None
    out = legal_info.parent
    top = out.parent
    if (out.name == "output" and _inside(top, scanned) and (top / ".config").is_file()
            and (top / "package").is_dir()):
        return top
    # Defensive: find_build_output yields legal-info/ folders below *scanned*
    # only, so output/ lies inside; kept should the finder ever change.
    return out if _inside(out, scanned) else None


#: How deep below the scanned folder a configured build is looked for (F26):
#: the folder itself, a build folder in it (output/, build-arm/) and one
#: level more (a project folder holding Buildroot and its O= folders).
CONFIGURED_BUILD_DEPTH = 2
#: Folders of a Buildroot tree or output that hold no further build below
#: them; each is still checked itself (`make O=build` is a build).
_NO_BUILD_BELOW = frozenset({"build", "dl", "host", "target", "staging", "per-package",
                             "images", "package", "board", "configs", "support",
                             "toolchain", "linux", "boot", "fs", "system", "utils",
                             "docs", "arch", "legal-info", "node_modules"})


def _configured_builds(path: Path) -> list[Path]:
    """The configured Buildroot builds at most CONFIGURED_BUILD_DEPTH below
    *path*: an in-tree Buildroot folder (.config, Makefile, package/) or an
    O= output folder (.config and the Makefile Buildroot wrote there). After
    a plain `make` there is no SBOM file; such a build is still a build
    (F26). No link out of *path* is followed."""
    found: list[Path] = []
    level = [path]
    for depth in range(CONFIGURED_BUILD_DEPTH + 1):
        below: list[Path] = []
        for folder in level:
            if not _inside(folder, path):
                continue
            if buildroot_make_dir(folder) == folder:
                found.append(folder)
                continue          # a build holds no further build
            if depth == CONFIGURED_BUILD_DEPTH or (
                    folder != path and folder.name in _NO_BUILD_BELOW):
                continue
            try:
                entries = sorted(folder.iterdir())
            except OSError:
                continue
            below.extend(e for e in entries
                         if e.is_dir() and not e.is_symlink() and not e.name.startswith("."))
        level = below
    return found


#: The inside of a Buildroot output folder: package sources, host tools,
#: the target root and the per-package copies. No walk of the scanned folder
#: enters them (F26); the Buildroot reader takes them from the build's list.
BUILD_INTERNALS = ("build", "host", "target", "staging", "per-package")


def build_internals(path: Path) -> list[Path]:
    """The folders of the configured Buildroot builds under *path* that no
    walk enters: output/{build,host,target,...} and dl/ of an in-tree build,
    the same of an O= folder, and of *path* when it is the output/ of an
    in-tree build."""
    from jochwacht_sbom.sbom.buildroot_show_info import tree_above

    outputs: list[Path] = []
    for root in _configured_builds(path):
        if (root / "package").is_dir():          # in-tree: the tree around output/
            outputs.append(root / "output")
            if (root / "dl").is_dir() and _inside(root / "dl", path):
                outputs.append(root / "dl")
        else:
            outputs.append(root)
    if tree_above(path) is not None:
        outputs.append(path)
    found: list[Path] = []
    for out in outputs:
        if out.name == "dl":
            found.append(out)
            continue
        found.extend(out / name for name in BUILD_INTERNALS
                     if (out / name).is_dir() and _inside(out / name, path))
    return found


def find_buildroot_builds(path: Path) -> list[Path]:
    """The Buildroot build folders under *path* (none from outside it): those
    with Buildroot's SBOM in legal-info/ and the configured ones (F26)."""
    _, legal_dirs = find_build_output(path)
    found: list[Path] = []
    for legal in legal_dirs:
        root = _build_root(legal, path)
        if root is not None and root not in found:
            found.append(root)
    for root in _configured_builds(path):
        if root not in found:
            found.append(root)
    return found


def read_buildroot_builds(
    path: Path, *, buildroot_source: Path | None = None, run_make: bool = False,
) -> list[BuildrootBuild]:
    """Every Buildroot build under *path*, read by the shared core.

    *buildroot_source*: the Buildroot tree of an O= build outside *path*,
    read only if the build's output/Makefile names exactly it. Whoever scans
    foreign build folders does not pass it, nor *run_make* (`make show-info`
    executes the build's makefiles).
    """
    builds: list[BuildrootBuild] = []
    for root in find_buildroot_builds(path):
        build = read_buildroot_build(root, buildroot_source=buildroot_source,
                                     run_make=run_make)
        if build is not None:
            builds.append(build)
    return builds


#: Bounds of the licence files read per package, the suite's
#: (importer._buildroot_license_texts, suite-c 883c184).
MAX_LICENSE_FILES = 64
MAX_LICENSE_FILE_BYTES = 512 * 1024


def legal_info_of(root: Path) -> Path | None:
    """The legal-info/ that holds the SBOM of a build read at *root*
    (output/ itself, or an in-tree Buildroot folder around output/)."""
    for candidate in (root / "legal-info", root / "output" / "legal-info"):
        if (candidate / "buildroot.cdx.json").is_file() and not candidate.is_symlink():
            return candidate
    return None


def buildroot_license_texts(legal_info: Path | None, folder: str) -> dict[str, str]:
    """The licence files legal-info copied for one package
    (licenses/<name>-<version>/ or host-licenses/…), by path inside that
    folder; no link, nothing outside it, within the bounds. The same rule as
    the suite's, so "Public domain" counts in both halves alike."""
    if legal_info is None or not folder:
        return {}
    base = legal_info / folder
    try:
        root = base.resolve(strict=True)
        legal = legal_info.resolve(strict=True)
    except OSError:
        return {}
    if base.is_symlink() or not root.is_dir() or legal not in root.parents:
        return {}
    texts: dict[str, str] = {}
    for f in sorted(root.rglob("*")):
        if len(texts) >= MAX_LICENSE_FILES:
            break
        try:
            if f.is_symlink() or not f.is_file() or f.stat().st_size > MAX_LICENSE_FILE_BYTES:
                continue
            texts[f.relative_to(root).as_posix()] = f.read_text(encoding="utf-8",
                                                               errors="replace")
        except OSError:
            continue
    return texts
