"""Meson wrap files (``subprojects/*.wrap``): the fallback a project ships
for a dependency (#698).

A wrap is used only when the system offers no such dependency (or the build
forces the fallback). Without the build it is not known which one was
built, so a wrap never gives the component its version. It names what the
fallback would be, marked as such:

- ``jochwacht:fallback-version``: from a ``[wrap-file]`` (the archive is
  fixed by ``source_hash``): ``wrapdb_version``, else the version in
  ``directory`` / ``source_filename`` (mesa: libdrm 2.4.133); from a
  ``[wrap-git]`` only a revision in the form of a release, three parts
  (wayland ``1.24.0``, DirectX-Headers ``v1.611.0``): a ref like ``1.28`` can
  be a branch (gstreamer has one), offline that is not known.
- ``jochwacht:fallback-commit``: a ``[wrap-git]`` pinned to a commit.
- ``jochwacht:fallback-revision``: any other revision, as written
  (``head``, ``main``, ``1.28``): no version.
- ``jochwacht:fallback-source``: the wrap file, relative to the scanned folder.

A wrap belongs to a dependency by the exact name Meson looks up: a name in
``[provide]`` or the wrap's own name. Nothing is matched loosely (mesa's
``dependency('libelf')`` is not the Rust crate ``elf`` of elf-0.8-rs.wrap);
a name two wraps provide marks nothing.
"""

from __future__ import annotations

import configparser
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from jochwacht_sbom.core.file_limit import too_large

_SHA = re.compile(r"[0-9a-f]{40}")
_RELEASE = re.compile(r"v?(\d+\.\d+\.\d+)")
_IN_NAME = re.compile(r"-(\d+(?:\.\d+)+)(?:\.tar\.\w+|\.tgz|\.zip)?$")
_SKIP_DIRS = {".git", "build", "node_modules", "packagecache"}


@dataclass
class Wrap:
    source: str
    version: str = ""
    commit: str = ""
    revision: str = ""

    def properties(self) -> dict[str, str]:
        props = {"fallback-source": self.source}
        if self.version:
            props["fallback-version"] = self.version
        if self.commit:
            props["fallback-commit"] = self.commit
        if self.revision:
            props["fallback-revision"] = self.revision
        return props


class MesonWraps:
    """The wraps of a scanned folder, by the dependency names they provide."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.by_name: dict[str, Wrap | None] = {}
        for folder, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if d not in _SKIP_DIRS and not d.startswith(".")]
            if Path(folder).name != "subprojects":
                continue
            for name in sorted(f for f in files if f.endswith(".wrap")):
                self._read(Path(folder) / name)

    def _read(self, path: Path) -> None:
        if too_large(path):
            return
        parser = configparser.ConfigParser(interpolation=None)
        try:
            parser.read_string(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, configparser.Error):
            return
        wrap = Wrap(source=path.relative_to(self.root).as_posix())
        if parser.has_section("wrap-file"):
            sec = parser["wrap-file"]
            base = sec.get("wrapdb_version", "").rsplit("-", 1)[0]
            named = next((m.group(1) for m in (_IN_NAME.search(sec.get(k, ""))
                          for k in ("directory", "source_filename")) if m), "")
            wrap.version = base or named
        elif parser.has_section("wrap-git"):
            rev = parser["wrap-git"].get("revision", "").strip()
            if _SHA.fullmatch(rev):
                wrap.commit = rev
            elif (m := _RELEASE.fullmatch(rev)) is not None:
                wrap.version = m.group(1)
            else:
                wrap.revision = rev or "HEAD"
        else:
            return
        names = {path.stem}
        if parser.has_section("provide"):
            provide = parser["provide"]
            names.update(n.strip() for n in provide.get("dependency_names", "").split(","))
            names.update(k for k in provide if k not in ("dependency_names", "program_names"))
        for n in names - {""}:
            self.by_name[n] = None if n in self.by_name else wrap   # two wraps: unknown

    @classmethod
    def mark(cls, root: Path, components: list[Any]) -> None:
        """Read the wraps under *root* only when a Meson component lacks a version."""
        if any(c.ecosystem == "meson" and not c.version for c in components):
            cls(root).annotate(components)

    def annotate(self, components: list[Any]) -> None:
        """Mark each Meson component without a version that a wrap provides."""
        if not self.by_name:
            return
        for comp in components:
            if comp.ecosystem != "meson" or comp.version:
                continue
            wrap = self.by_name.get(comp.name)
            if wrap is not None:
                comp.properties.update(wrap.properties())
