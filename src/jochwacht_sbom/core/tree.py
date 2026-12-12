"""The rules of every walk through the scanned folder (#327).

The tool reads only the folder it is given. kunde4 (03.12.2026): a link in
the project to a folder outside it brought a foreign CMakeCache.txt into the
bill (OpenSSL 1.0.1 as required), and an unpacked Debian rootfs with
``var/run -> /run`` ended in "internal error (PermissionError)", because
``Path.is_dir()`` raises on a folder the user may not enter.

- :func:`inside`: the entry, links resolved, lies in the root.
- :func:`entries`: the sorted entries of a folder; a folder that cannot be
  listed is noted as not read, never a crash.
- :func:`is_dir` / :func:`is_file`: without an exception.
- :func:`note_unreadable` / :func:`unreadable_names`: what could not be read,
  for the closing output (names only, never paths).
- :func:`note_not_understood` / :func:`not_understood`: files a reader could
  not understand (#300), for the closing output.
- :func:`prune`: folders every walk lists as empty (F26: the inside of a
  Buildroot build, which its own reader takes from the build's list).
"""

from __future__ import annotations

import os
from pathlib import Path

from jochwacht_sbom.core.log import get_logger

logger = get_logger(__name__)


def inside(entry: Path, root: Path) -> bool:
    """Whether *entry*, links resolved, is *root* or lies below it. *root*
    is resolved here too, so a relative root works."""
    try:
        return entry.resolve().is_relative_to(root.resolve())
    except (OSError, RuntimeError):     # RuntimeError: a link loop (3.11)
        return False


def is_dir(entry: Path) -> bool:
    try:
        return entry.is_dir()
    except OSError:
        return False


def is_file(entry: Path) -> bool:
    try:
        return entry.is_file()
    except OSError:
        return False


#: Resolved path → name of what a walk or a reader could not read.
_UNREADABLE: dict[str, str] = {}


def note_unreadable(path: Path) -> None:
    """Record *path* as not read (no permission); named once per run."""
    try:
        key = str(path.resolve())
    except (OSError, RuntimeError):
        key = str(path)
    if key not in _UNREADABLE:
        _UNREADABLE[key] = path.name or str(path)
        logger.warning("Not read (no permission): %s", path)


def reset_unreadable() -> None:
    _UNREADABLE.clear()
    _LINKS_OUT.clear()
    _NOT_UNDERSTOOD.clear()
    _REQUIREMENTS.clear()
    _REQ_INCOMPLETE.clear()
    _REQ_CONSTRAINTS.clear()
    _PIO_EXTRA_MISSING.clear()
    _LOCK_UNSCOPED.clear()
    _VERSION_MANAGED.clear()
    _POM_PARENTS_UNREAD.clear()
    _TOO_DEEP.clear()


#: How many folder levels below the scanned folder a walk reads (#711). It
#: was 5, and what lay deeper was left out without a word: dotnet/iot lost
#: five projects. Measured 08.12.2026 on 82 real repositories: the deepest
#: folder is 12 levels down, reading 30 levels took no longer than 5. Every
#: walk skips a folder it has already read (links inside), so the limit is
#: no loop guard, only a bound; what it cuts off is named (:func:`too_deep`).
MAX_DEPTH = 32

#: Folders below MAX_DEPTH, relative to the scanned folder, not read.
_TOO_DEEP: set[str] = set()


def note_too_deep(relative: str) -> None:
    """Record a folder (relative to the scanned folder) as not read: it lies
    deeper than the walk's limit."""
    if relative not in _TOO_DEEP:
        _TOO_DEEP.add(relative)
        logger.warning("Not read (deeper than %d folder levels): %s", MAX_DEPTH, relative)


def too_deep() -> list[str]:
    return sorted(_TOO_DEEP)


def reset_too_deep() -> None:
    """Forget the folders noted as too deep (the collector resets them with
    :func:`reset_unreadable`)."""
    _TOO_DEEP.clear()


#: Resolved path → (path as given, why) of a file a reader could not
#: understand (#300): broken JSON, TOML or YAML, a top level of the wrong
#: kind. The bill lacks what it holds; the run says so at the end.
_NOT_UNDERSTOOD: dict[str, tuple[Path, str]] = {}


def note_not_understood(path: Path, why: str) -> None:
    """Record *path* as read but not understood; named once per run."""
    try:
        key = str(path.resolve())
    except (OSError, RuntimeError):
        key = str(path)
    _NOT_UNDERSTOOD.setdefault(key, (path, why))


def not_understood() -> list[tuple[Path, str]]:
    """The files no reader understood, in the order of their paths."""
    return [_NOT_UNDERSTOOD[k] for k in sorted(_NOT_UNDERSTOOD)]


#: Links in the scanned folder that lead out of it, relative, not followed.
_LINKS_OUT: set[str] = set()


def note_link_outside(relative: str) -> None:
    """Record a link out of the scanned folder (relative to it) as not followed."""
    if relative not in _LINKS_OUT:
        _LINKS_OUT.add(relative)
        logger.info("Not followed (link out of the scanned folder): %s", relative)


def links_outside() -> list[str]:
    return sorted(_LINKS_OUT)


def unreadable_names() -> list[str]:
    """Names (never paths) of what could not be read, sorted, each once."""
    return sorted(set(_UNREADABLE.values()))


#: Resolved folders no walk enters (F26). A Buildroot build holds the
#: unpacked source of every package (output/build), the host tools (host/)
#: and the target root (target/): ~170 000 folders on a qemu_aarch64 build,
#: walked by every finder and reader of the scanned folder, 4 to 5 minutes
#: without output (measured 12.12.2026). Their content is the build's own
#: list, read by the Buildroot reader from known paths, not by a walk.
_PRUNED: set[Path] = set()
_PRUNED_NAMES: set[str] = set()


def prune(folders: list[Path]) -> None:
    """Have every walk list *folders* as empty for this run."""
    for folder in folders:
        try:
            _PRUNED.add(folder.resolve())
        except (OSError, RuntimeError):
            continue
        _PRUNED_NAMES.add(folder.name)


def pruned(folder: Path) -> bool:
    """Whether *folder* is one no walk enters (:func:`prune`)."""
    if not _PRUNED or folder.name not in _PRUNED_NAMES:
        return False
    try:
        return folder.resolve() in _PRUNED
    except (OSError, RuntimeError):
        return False


def reset_pruned() -> None:
    _PRUNED.clear()
    _PRUNED_NAMES.clear()


def glob(path: Path, pattern: str) -> list[Path]:
    """``path.glob(pattern)``, but a ``**/<name>`` pattern does not enter a
    pruned folder (:func:`prune`). Nothing pruned: exactly ``path.glob``."""
    from fnmatch import fnmatchcase

    rest = pattern[3:]
    if not _PRUNED or not pattern.startswith("**/") or "/" in rest:
        return list(path.glob(pattern))
    found: list[Path] = []
    for folder, dirnames, filenames in os.walk(path, followlinks=False):
        here = Path(folder)
        dirnames[:] = [d for d in dirnames if not pruned(here / d)]
        found.extend(here / f for f in filenames if fnmatchcase(f, rest))
        found.extend(here / d for d in dirnames if fnmatchcase(d, rest))
    return found


def entries(folder: Path) -> list[Path]:
    """The entries of *folder*, sorted; [] when it cannot be listed (a folder
    without permission is noted as not read) or is pruned (:func:`prune`)."""
    if pruned(folder):
        return []
    try:
        return sorted(folder.iterdir())
    except PermissionError:
        note_unreadable(folder)
        return []
    except OSError:
        return []


def enterable(folder: Path) -> bool:
    """Whether the user may list *folder* and reach what is in it; a folder
    without permission is noted as not read (#327: a run on an unpacked
    rootfs ended in PermissionError)."""
    if os.access(folder, os.R_OK | os.X_OK):
        return True
    note_unreadable(folder)
    return False


def readable(file: Path) -> bool:
    """Whether the user may read *file*; noted as not read when not."""
    if os.access(file, os.R_OK):
        return True
    note_unreadable(file)
    return False


#: Resolved path → [path, own requirements, development material] of every
#: pip requirements file read (#300, coordination 04.12.2026: each named
#: with its number in the output).
_REQUIREMENTS: dict[str, list[object]] = {}


def note_requirements_file(path: Path, count: int) -> None:
    try:
        key = str(path.resolve())
    except (OSError, RuntimeError):
        key = str(path)
    _REQUIREMENTS.setdefault(key, [path, count, False])


def note_requirements_dev(path: Path) -> None:
    try:
        key = str(path.resolve())
    except (OSError, RuntimeError):
        key = str(path)
    if key in _REQUIREMENTS:
        _REQUIREMENTS[key][2] = True


#: Constraints files met as requirements files (#511): named, not read.
_REQ_CONSTRAINTS: list[Path] = []


def note_requirements_constraints(path: Path) -> None:
    if path not in _REQ_CONSTRAINTS:
        _REQ_CONSTRAINTS.append(path)


def requirements_constraints() -> list[Path]:
    return sorted(_REQ_CONSTRAINTS)


#: #542: extra_configs patterns of a platformio.ini that match no file
#: (WLED's platformio_override.ini, a user's local file): PlatformIO reads
#: none either, so the bill is what it builds; the run names them.
_PIO_EXTRA_MISSING: list[tuple[Path, str]] = []


def note_pio_extra_missing(path: Path, pattern: str) -> None:
    if (path, pattern) not in _PIO_EXTRA_MISSING:
        _PIO_EXTRA_MISSING.append((path, pattern))


def pio_extra_missing() -> list[tuple[Path, str]]:
    return list(_PIO_EXTRA_MISSING)


#: #491: lockfiles whose development packages could not be told apart
#: (a yarn.lock without a package.json beside it): all listed as shipped
_LOCK_UNSCOPED: list[tuple[Path, str]] = []


def note_lock_unscoped(path: Path, why: str) -> None:
    if (path, why) not in _LOCK_UNSCOPED:
        _LOCK_UNSCOPED.append((path, why))


def lock_unscoped() -> list[tuple[Path, str]]:
    return list(_LOCK_UNSCOPED)


def requirements_files() -> list[tuple[Path, int, bool]]:
    """``(path, own requirements, development material)``, by path."""
    return [(v[0], v[1], v[2]) for _, v in sorted(_REQUIREMENTS.items())]  # type: ignore[misc]


#: (path, line) of a requirement pip refuses (#301, kunde2: ``requests==``):
#: listed without a version, the line named in the output.
_REQ_INCOMPLETE: list[tuple[Path, str]] = []


def note_requirement_incomplete(path: Path, line: str) -> None:
    if (path, line) not in _REQ_INCOMPLETE:
        _REQ_INCOMPLETE.append((path, line))


def requirements_incomplete() -> list[tuple[Path, str]]:
    """``(file, line)`` of every requirement pip refuses, in reading order."""
    return list(_REQ_INCOMPLETE)


#: Maven components a pom.xml lists without ``<version>`` (coordination
#: 05.12.2026): the version comes from a dependencyManagement — a parent
#: POM's or an imported BOM's — which the collector does not resolve.
_VERSION_MANAGED: set[str] = set()

#: Parent poms not read (#509): "g:a:v (reason)".
_POM_PARENTS_UNREAD: set[str] = set()


def note_pom_parent_unread(text: str) -> None:
    _POM_PARENTS_UNREAD.add(text)


def pom_parents_unread() -> list[str]:
    return sorted(_POM_PARENTS_UNREAD)


def note_version_managed(name: str) -> None:
    _VERSION_MANAGED.add(name)


def version_managed() -> list[str]:
    """Names of the Maven components a pom.xml lists without a version."""
    return sorted(_VERSION_MANAGED)
