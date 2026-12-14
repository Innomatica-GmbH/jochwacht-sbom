"""The west workspace a Zephyr build ran in (#961): its folder, its manifest,
the folder of each project and whether ``west update`` fetched it.

``.west/config`` marks the workspace (``topdir``). ``[manifest] path`` and
``file`` name the manifest; ``[zephyr] base`` the Zephyr folder (default: the
manifest's folder, ``zephyr`` in a workspace made with ``west init -m
…/zephyr``). A project's folder is its ``path:``, else its name; the
manifests a project imports are followed one level, as sbom/west.py does.
"""

from __future__ import annotations

import configparser
from dataclasses import dataclass
from pathlib import Path

import yaml

from jochwacht_sbom.core import tree
from jochwacht_sbom.core.file_limit import too_large


def text(path: Path) -> str:
    """The file as text; "" when it is no readable file or too large."""
    if not tree.is_file(path) or not tree.readable(path) or too_large(path):
        return ""
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _projects_of(file: Path) -> list[dict[str, object]]:
    try:
        data = yaml.load(text(file) or "{}", Loader=yaml.BaseLoader)  # noqa: S506 - text stays text
    except yaml.YAMLError:
        return []
    manifest = data.get("manifest") if isinstance(data, dict) else None
    projects = manifest.get("projects") if isinstance(manifest, dict) else None
    return [p for p in projects or [] if isinstance(p, dict) and p.get("name")]


@dataclass(frozen=True)
class WestWorkspace:
    """A west workspace as it lies on this machine now."""

    topdir: Path
    manifest_path: str
    manifest_file: str
    zephyr_base: str          # the Zephyr folder, relative to topdir

    @classmethod
    def around(cls, *folders: Path) -> WestWorkspace | None:
        """The workspace holding the first of *folders* that lies in one."""
        for folder in folders:
            here = folder.resolve()
            for top in (here, *here.parents):
                config = top / ".west" / "config"
                if tree.is_file(config):
                    return cls._read(top, text(config))
        return None

    @classmethod
    def _read(cls, top: Path, config: str) -> WestWorkspace:
        parser = configparser.RawConfigParser(strict=False)
        try:
            parser.read_string(config)
        except configparser.Error:
            parser = configparser.RawConfigParser()
        path = parser.get("manifest", "path", fallback="").strip().strip("/")
        file = parser.get("manifest", "file", fallback="west.yml").strip() or "west.yml"
        base = parser.get("zephyr", "base", fallback="").strip().strip("/") or path
        return cls(top, path, file, base)

    def projects(self) -> dict[str, str]:
        """West project name → its folder, of the manifest and of the
        manifests it imports."""
        out: dict[str, str] = {}
        for project in _projects_of(self.topdir / self.manifest_path / self.manifest_file):
            folder = str(project.get("path") or project["name"]).strip("/")
            out[str(project["name"])] = folder
            spec = project.get("import")
            if spec in (None, "", "false", "False"):
                continue
            imported = spec.get("file") if isinstance(spec, dict) else spec
            name = str(imported) if isinstance(imported, str) and \
                imported.lower() != "true" else "west.yml"
            # import: {path-prefix: deps}: the imported projects lie below it
            prefix = str(spec.get("path-prefix") or "").strip("/") \
                if isinstance(spec, dict) else ""
            for sub in _projects_of(self.topdir / folder / name):
                where = str(sub.get("path") or sub["name"]).strip("/")
                out.setdefault(str(sub["name"]), f"{prefix}/{where}" if prefix else where)
        return out

    def repositories(self) -> list[str]:
        """The folders of every repository of the workspace: the manifest's
        own (``self``) and each project's."""
        return [f for f in [self.manifest_path, *self.projects().values()] if f]

    def fetched(self, folder: str) -> bool:
        """A folder with content: ``west update`` or ``git submodule update``
        filled it (git leaves an empty folder for a submodule not fetched)."""
        where = self.topdir / folder
        return tree.is_dir(where) and bool(tree.entries(where))

    def references(self, folder: str) -> tuple[str, str]:
        """(CPE, purl) the project states of itself in ``zephyr/module.yml``,
        ``security: external-references`` (what ``west spdx`` takes):
        ``cpe:2.3:a:trustedfirmware:tf-psa-crypto:1.1.1:…`` and
        ``pkg:github/Mbed-TLS/TF-PSA-Crypto@v1.1.1``; "" for what it does not state."""
        try:
            data = yaml.safe_load(text(self.topdir / folder / "zephyr" / "module.yml") or "{}")
        except yaml.YAMLError:
            return "", ""
        security = data.get("security") if isinstance(data, dict) else None
        refs = security.get("external-references") if isinstance(security, dict) else None
        refs = [str(r).strip() for r in refs or [] if isinstance(r, str)] \
            if isinstance(refs, list) else []
        cpe = next((r for r in refs if r.startswith("cpe:2.3:") and len(r.split(":")) == 13
                    and r.split(":")[5] not in ("", "*", "-")), "")
        purl = next((r for r in refs if r.startswith("pkg:") and "@" in r), "")
        return cpe, purl

    def holds(self, folder: str | Path) -> bool:
        """Does *folder* (absolute) lie inside the workspace?"""
        return tree.inside(Path(folder), self.topdir)


__all__ = ["WestWorkspace", "text"]
