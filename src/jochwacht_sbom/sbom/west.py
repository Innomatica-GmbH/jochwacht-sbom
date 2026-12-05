"""Zephyr ``west.yml``: the module list of a west workspace.

Every project in the manifest is a component with its repository. A
revision that pins — a tag (``v3.6.0``, ``3.6.0``, ``zephyr-v3.6.0``) or a
commit hash — is the version. A branch (``main``, ``develop``, ``ncs-2.6``)
names a moving target: the version stays empty, the purl carries no
``@``, and the branch travels as the declaration ``branch:<name>``.

An ``import:`` (#472) is followed when the west workspace lies inside the
scanned folder: the imported project is checked out beside the manifest
repository (``<topdir>/.west`` marks the workspace, ``west update`` puts
the project at ``<topdir>/<path>``), its west.yml is read with the
name-allowlist/-blocklist. It is read as ``west update`` left it; when the
importing project follows a branch, the modules it brings follow it too:
no fixed version, ``branch:<name>``. One level; the run stays offline.

Shared file: the open collector carries a generated copy (ci/sync-twin.py),
so both tools read west.yml with the same code.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

import yaml

from jochwacht_sbom.core.log import get_logger
from jochwacht_sbom.core.revisions import is_pinned_revision
from jochwacht_sbom.sbom.scanner import Dependency, _make_purl

logger = get_logger(__name__)

__all__ = ["WestImport", "is_pinned_revision", "read_west_manifest", "west_imports"]


def _clean(value: Any) -> str:
    """A string field without control and format characters, trimmed;
    anything that is not a string is no value."""
    if isinstance(value, bool):
        return ""
    if isinstance(value, (int, float)):
        value = str(value)          # "revision: 3.6", "name: 77"
    if not isinstance(value, str):
        return ""
    return "".join(ch for ch in value if unicodedata.category(ch) not in ("Cc", "Cf")).strip()


@dataclass
class WestImport:
    """One ``import:`` of a manifest: the importing project, the modules it
    chooses (empty: all), the imported west.yml when it can be read, and
    why not when it cannot."""

    project: str
    chosen: tuple[str, ...]
    manifest: Path | None
    why_not: str = ""


def read_west_manifest(path: Path, root: Path | None = None) -> list[Dependency]:
    """The projects of one ``west.yml`` as components, and the modules its
    imports bring when the workspace lies inside *root* (the scanned folder).

    A file of unexpected form (not UTF-8, wrong types, deep nesting) is
    skipped with a warning; the run goes on.
    """
    try:
        if _imported_project_manifest(path):
            # zephyr/west.yml of a workspace: read only through the import
            # that chooses from it, never all of its modules on its own
            return []
        deps = _read(path)
        for imp in west_imports(path, root):
            if imp.manifest is not None:
                deps.extend(_imported(path, imp))
        return deps
    except (OSError, UnicodeDecodeError, yaml.YAMLError, RecursionError,
            AttributeError, TypeError, ValueError) as exc:
        logger.warning("Skipped %s: %s", path, type(exc).__name__)
        return []


def _manifest(path: Path) -> dict[str, Any] | None:
    # BaseLoader: every scalar stays the text that was written. safe_load
    # turns "revision: 3.10" into the float 3.1 and "name: 77" into an int
    # BaseLoader constructs no objects either.
    data = yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)  # noqa: S506
    manifest = data.get("manifest") if isinstance(data, dict) else None
    return manifest if isinstance(manifest, dict) else None


def _imported_project_manifest(path: Path) -> bool:
    """Whether *path* lies in a west workspace whose manifest repository is
    another folder (``.west/config``: ``[manifest] path``)."""
    import configparser

    folder = path.resolve().parent
    for topdir in folder.parents:
        config = topdir / ".west" / "config"
        if not config.is_file():
            continue
        parser = configparser.RawConfigParser(strict=False)
        try:
            parser.read_string(config.read_text(encoding="utf-8"))
            manifest_path = parser.get("manifest", "path", fallback="").strip().strip("/")
        except (OSError, UnicodeDecodeError, configparser.Error):
            return False
        return bool(manifest_path) and folder != (topdir / manifest_path).resolve()
    return False


def _inside(entry: Path, root: Path) -> bool:
    try:
        entry.resolve().relative_to(root.resolve())
    except (OSError, ValueError):
        return False
    return True


def _names(value: Any) -> tuple[str, ...]:
    items = value if isinstance(value, list) else [value] if value else []
    return tuple(n for n in (_clean(i) for i in items) if n)


def west_imports(path: Path, root: Path | None = None) -> list[WestImport]:
    """Every project of *path* with an ``import:``. Its west.yml is found
    only inside a west workspace (``.west`` beside the manifest repository)
    that lies inside *root*; without *root* nothing outside *path* is read."""
    try:
        manifest = _manifest(path)
    except (OSError, UnicodeDecodeError, yaml.YAMLError, RecursionError, ValueError):
        return []
    projects = (manifest or {}).get("projects") or []
    topdir = path.resolve().parent.parent
    workspace = (topdir / ".west").is_dir()
    out: list[WestImport] = []
    for project in projects if isinstance(projects, list) else []:
        if not isinstance(project, dict):
            continue
        spec = project.get("import")
        if spec in (None, "", "false", "False", False):
            continue
        name = _clean(project.get("name"))
        if not name:
            continue
        file = "west.yml"
        chosen: tuple[str, ...] = ()
        if isinstance(spec, str) and spec.lower() not in ("true",):
            file = _clean(spec)
        elif isinstance(spec, dict):
            file = _clean(spec.get("file")) or file
            chosen = _names(spec.get("name-allowlist"))
        where = topdir / (_clean(project.get("path")) or name) / file
        if not workspace:
            out.append(WestImport(name, chosen, None, "no west workspace (.west) around it"))
        elif root is None or not _inside(topdir, root):
            out.append(WestImport(name, chosen, None,
                                  "the west workspace lies outside the scanned folder"))
        elif not where.is_file():
            out.append(WestImport(name, chosen, None,
                                  f"{name} is not checked out (west update)"))
        else:
            out.append(WestImport(name, chosen, where))
    return out


def _imported(path: Path, imp: WestImport) -> list[Dependency]:
    """The modules *imp* brings, filtered by its allow- and blocklist; on a
    branch of the importing project they carry no fixed version."""
    if imp.manifest is None:
        return []
    importing = next((p for p in (_manifest(path) or {}).get("projects") or []
                      if isinstance(p, dict) and _clean(p.get("name")) == imp.project), {})
    spec = importing.get("import")
    blocked = _names(spec.get("name-blocklist")) if isinstance(spec, dict) else ()
    revision = _clean(importing.get("revision"))
    follows_branch = bool(revision) and not is_pinned_revision(revision)
    out: list[Dependency] = []
    for dep in _read(imp.manifest):
        if (imp.chosen and dep.name not in imp.chosen) or dep.name in blocked:
            continue
        if follows_branch:
            dep.version = ""
            dep.purl = (dep.purl or "").split("@", 1)[0] or dep.purl
            dep.declared_range = f"branch:{revision}"
        out.append(dep)
    logger.info("Followed the import of %s: %d modules", imp.project, len(out))
    return out


def _read(path: Path) -> list[Dependency]:
    deps: list[Dependency] = []
    manifest = _manifest(path)
    if manifest is None:
        return deps

    remote_list = manifest.get("remotes") or []
    projects = manifest.get("projects") or []
    defaults = manifest.get("defaults") or {}
    if not isinstance(remote_list, list) or not isinstance(projects, list) \
            or not isinstance(defaults, dict):
        raise TypeError("remotes/projects must be lists, defaults a mapping")
    remotes = {
        _clean(r.get("name")): _clean(r.get("url-base"))
        for r in remote_list
        if isinstance(r, dict)
    }
    default_remote = _clean(defaults.get("remote")) or (next(iter(remotes), ""))

    for project in projects:
        if not isinstance(project, dict):
            continue
        name = _clean(project.get("name"))
        revision = _clean(project.get("revision"))
        if not name or not revision:
            continue
        repo_path = _clean(project.get("repo-path")) or name
        base = remotes.get(_clean(project.get("remote")) or default_remote, "")
        pinned = is_pinned_revision(revision)
        version = revision if pinned else ""
        purl = None
        if base.startswith("https://github.com/"):
            org = base[len("https://github.com/"):].strip("/")
            purl = (f"pkg:github/{quote(org, safe='/')}/{quote(repo_path, safe='')}"
                    + (f"@{quote(revision, safe='.+-_~')}" if pinned else ""))
        deps.append(Dependency(
            name=name,
            version=version,
            ecosystem="github",
            purl=purl or _make_purl("generic", name, version),
            declared_range="" if pinned else f"branch:{revision}",
        ))

    logger.info("Found %d west modules in %s", len(deps), path)
    return deps
