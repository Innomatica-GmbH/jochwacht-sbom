"""A Zephyr build: what ``west build`` compiled into the image (#961).

Measured 14.12.2026 on Zephyr 4.5.0, ``samples/subsys/mgmt/mcumgr/smp_svr`` with
Bluetooth and mcuboot (sysbuild) for ``nrf52840dk/nrf52840``, 12 of 84 west
projects fetched: 0.25.2 read the west workspace and listed 638 entries, all 83
projects of ``west.yml`` and the lockfiles of the tools and docs in the tree as
``required`` (130 findings on the service, none of them in the image), and
Zephyr itself only as ``pkg:generic/Zephyr`` without a version.

What the build states instead, written by every Zephyr build:

- ``domains.yaml`` of a sysbuild folder names its images (``smp_svr``,
  ``mcuboot``), each a build folder of its own below it.
- ``compile_commands.json`` of an image names every source compiled and every
  include folder: a west project with neither is not in the image (segger,
  picolibc, cmsis and tf-psa-crypto-drivers were fetched and not built).
- ``zephyr/include/generated/zephyr/version.h`` holds the kernel version the
  image was built from (``KERNEL_VERSION_STRING "4.5.0"``, ``BUILD_VERSION
  v4.5.0``).

The paths are those of the machine and folder the build ran in. They are
placed relative to the west workspace (``ZEPHYR_BASE`` of the image's cache
against ``.west/config``), so a build copied or mounted elsewhere is read the
same. Without such a build folder nothing changes, and the output says that
the workspace was read, not the image.
"""

from __future__ import annotations

import configparser
import json
import os
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

import yaml

from jochwacht_sbom.core import tree
from jochwacht_sbom.core.file_limit import too_large
from jochwacht_sbom.sbom.build_folder import EVIDENCE_VERSION, NOT_IN_BUILD, not_in_build_reason

if TYPE_CHECKING:
    from jochwacht_sbom.payload import CheckComponent

#: Ecosystems a Zephyr image is not built from: package managers of the tools,
#: tests and docs in the workspace (pip, cargo, npm, go …).
_SOURCE_ECOSYSTEMS = frozenset({"github", "generic", "cmake", "make", "meson", "autotools",
                                "configure", "buildroot", "yocto"})
_INCLUDE_FLAGS = ("-I", "-isystem", "-iquote", "-idirafter")
_KERNEL_VERSION = re.compile(r'^#define\s+KERNEL_VERSION_STRING\s+"([^"]+)"', re.M)
_BUILD_VERSION = re.compile(r"^#define\s+BUILD_VERSION\s+(\S+)", re.M)
_VERSION_H = Path("zephyr/include/generated/zephyr/version.h")

UNBUILT_WHY = "the Zephyr build compiled nothing of it into the image"
TOOLING_WHY = ("a package manager file of the west workspace (tools, tests, docs); "
               "the Zephyr build compiles none of it into the image")
WORKSPACE_ONLY = ("west workspace without a Zephyr build folder: the bill lists the "
                  "workspace (west.yml, the lockfiles of its tools), not the image; build "
                  "first (west build), or name the build with --build-dir")


def _text(path: Path) -> str:
    if not tree.is_file(path) or not tree.readable(path) or too_large(path):
        return ""
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _cache_value(cache: str, name: str) -> str:
    m = re.search(rf"^{re.escape(name)}:[A-Z]+=(.*)$", cache, re.M)
    return m.group(1).strip() if m else ""


@dataclass
class ZephyrImage:
    """One image of the build: its folder, what it compiled, its kernel version."""

    folder: Path
    label: str
    zephyr_base: str          # as recorded by the build
    compiled: set[str]        # recorded absolute paths: sources and include folders
    version: str
    build_version: str

    @classmethod
    def read(cls, folder: Path, label: str) -> ZephyrImage | None:
        """The image built in *folder*; None when it is no Zephyr image folder."""
        base = _cache_value(_text(folder / "CMakeCache.txt"), "ZEPHYR_BASE")
        version_h = _text(folder / _VERSION_H)
        commands = folder / "compile_commands.json"
        kernel = _KERNEL_VERSION.search(version_h)
        if not (base and kernel and tree.is_file(commands)):
            return None
        build = _BUILD_VERSION.search(version_h)
        return cls(folder, label, base, cls._compiled(commands), kernel.group(1),
                   build.group(1) if build else "")

    @staticmethod
    def _compiled(commands: Path) -> set[str]:
        try:
            entries = json.loads(_text(commands) or "[]")
        except ValueError:
            return set()
        out: set[str] = set()
        for entry in entries if isinstance(entries, list) else []:
            if not isinstance(entry, dict):
                continue
            where = str(entry.get("directory") or "")
            out.add(os.path.normpath(os.path.join(where, str(entry.get("file") or ""))))
            args = entry.get("arguments")
            if not isinstance(args, list):
                try:
                    args = shlex.split(str(entry.get("command") or ""))
                except ValueError:
                    args = []
            for i, arg in enumerate(args):
                arg = str(arg)
                for flag in _INCLUDE_FLAGS:
                    value = ""
                    if arg == flag and i + 1 < len(args):
                        value = str(args[i + 1])
                    elif arg.startswith(flag) and len(arg) > len(flag) and flag == "-I":
                        value = arg[len(flag):]
                    if value:
                        out.add(os.path.normpath(os.path.join(where, value)))
        return out


@dataclass
class ZephyrBuild:
    """The images of one Zephyr build and the west workspace they came from."""

    label: str
    images: list[ZephyrImage]
    topdir: Path                       # the west workspace now
    built: set[str] = field(default_factory=set)   # folders relative to topdir

    @classmethod
    def find(cls, root: Path, cache_files: list[str],
             build_dir: Path | None) -> ZephyrBuild | None:
        """The Zephyr build among the build folders found (CMakeCache.txt
        inside *root*) or the one given with ``--build-dir``."""
        folders = [(root / f).parent for f in cache_files]
        if build_dir is not None:
            folders.insert(0, build_dir)
        for folder in folders:
            label = ("<--build-dir>" if build_dir is not None and folder == build_dir
                     else folder.relative_to(root).as_posix() if tree.inside(folder, root)
                     else folder.name)
            build = cls._read(folder, label, root)
            if build is not None:
                return build
        return None

    @classmethod
    def _read(cls, folder: Path, label: str, root: Path) -> ZephyrBuild | None:
        try:
            domains = yaml.safe_load(_text(folder / "domains.yaml") or "{}")
        except yaml.YAMLError:
            domains = {}
        names = [str(d.get("name")) for d in (domains or {}).get("domains") or []
                 if isinstance(d, dict) and d.get("name")] if isinstance(domains, dict) else []
        found = [ZephyrImage.read(folder / n, f"{label}/{n}") for n in names]
        images = [i for i in found if i is not None] or [
            i for i in [ZephyrImage.read(folder, label)] if i is not None]
        # a build folder outside the workspace (--build-dir): the scanned one
        topdir = cls._topdir(folder) or cls._topdir(root)
        if not images or topdir is None:
            return None
        build = cls(label, images, topdir)
        build.built = build._built_folders()
        return build

    @staticmethod
    def _topdir(folder: Path) -> Path | None:
        here = folder.resolve()
        for top in (here, *here.parents):
            if tree.is_file(top / ".west" / "config"):
                return top
        return None

    def _manifest(self) -> tuple[str, str]:
        """(manifest folder, manifest file) of ``.west/config``."""
        parser = configparser.RawConfigParser(strict=False)
        try:
            parser.read_string(_text(self.topdir / ".west" / "config"))
        except configparser.Error:
            return "", "west.yml"
        return (parser.get("manifest", "path", fallback="").strip().strip("/"),
                parser.get("manifest", "file", fallback="west.yml").strip() or "west.yml")

    def _built_folders(self) -> set[str]:
        """Every compiled path, relative to the workspace the build ran in."""
        manifest, _file = self._manifest()
        out: set[str] = set()
        for image in self.images:
            base = image.zephyr_base.rstrip("/")
            recorded = base[: -len(manifest)].rstrip("/") if manifest and \
                base.endswith("/" + manifest) else os.path.dirname(base)
            for path in image.compiled:
                if path.startswith(recorded + "/"):
                    out.add(path[len(recorded) + 1:])
        return out

    def compiled(self, folder: str) -> bool:
        """Did an image compile a source or include a folder below *folder*?"""
        folder = folder.strip("/")
        return any(p == folder or p.startswith(folder + "/") for p in self.built)

    def _projects_of(self, file: Path) -> list[dict[str, object]]:
        try:
            data = yaml.load(_text(file) or "{}", Loader=yaml.BaseLoader)  # noqa: S506
        except yaml.YAMLError:
            return []
        manifest = data.get("manifest") if isinstance(data, dict) else None
        projects = manifest.get("projects") if isinstance(manifest, dict) else None
        return [p for p in projects or [] if isinstance(p, dict) and p.get("name")]

    def projects(self) -> dict[str, str]:
        """West project name → its folder, of the manifest and of the
        manifests it imports (one level, as sbom/west.py follows them)."""
        manifest, file = self._manifest()
        out: dict[str, str] = {}
        for project in self._projects_of(self.topdir / manifest / file):
            folder = str(project.get("path") or project["name"]).strip("/")
            out[str(project["name"])] = folder
            spec = project.get("import")
            if spec in (None, "", "false", "False"):
                continue
            imported = spec.get("file") if isinstance(spec, dict) else spec
            name = str(imported) if isinstance(imported, str) and \
                imported.lower() != "true" else "west.yml"
            for sub in self._projects_of(self.topdir / folder / name):
                out.setdefault(str(sub["name"]), str(sub.get("path") or sub["name"]).strip("/"))
        return out

    def kernel(self) -> CheckComponent:
        """Zephyr itself, with the version the image was built from."""
        from jochwacht_sbom.payload import CheckComponent

        image = self.images[0]
        version = image.version
        tag = f"v{version}"
        release = image.build_version == tag      # built from the release tag
        return CheckComponent(
            name="zephyr", version=version, ecosystem="github" if release else "generic",
            source_type="build-file",
            local_purl=(f"pkg:github/zephyrproject-rtos/zephyr@{tag}" if release
                        else f"pkg:generic/zephyr@{version}"),
            local_cpe=f"cpe:2.3:o:zephyrproject:zephyr:{version}:*:*:*:*:*:*:*",
            scope="required",
            properties={EVIDENCE_VERSION: f"{image.label}/{_VERSION_H.as_posix()}: "
                                          "KERNEL_VERSION_STRING"})

    def apply(self, comps: list[CheckComponent],
              root: Path) -> tuple[list[CheckComponent], str]:
        """*comps* (found in the scanned folder *root*) as the image has
        them, and the line saying what was read."""
        projects = self.projects()
        evidence = ", ".join(f"{i.label}/compile_commands.json" for i in self.images)
        out: list[CheckComponent] = [self.kernel()]
        left_out = unbuilt = tooling = 0
        for comp in comps:
            props = comp.properties or {}
            if comp.name.lower() == "zephyr" and comp.ecosystem in ("cmake", "github") \
                    and "git-submodule-path" not in props:
                continue                       # find_package(Zephyr), the west project: above
            folder = self._folder(comp, projects, root)
            if folder is not None:
                if not self._fetched(self.topdir / folder):
                    left_out += 1              # not fetched: no part of anything
                    continue
                if not self.compiled(folder):
                    unbuilt += 1
                    self._exclude(comp, UNBUILT_WHY, evidence)
            elif comp.source_type in ("lockfile", "manifest") and \
                    comp.ecosystem not in _SOURCE_ECOSYSTEMS and "copied-source" not in props:
                tooling += 1
                self._exclude(comp, TOOLING_WHY, evidence)
            out.append(comp)
        names = ", ".join(i.label.rsplit("/", 1)[-1] for i in self.images)
        built = sum(1 for f in projects.values() if self.compiled(f))
        line = (f"Zephyr build at {self.label} (images: {names}): zephyr {self.images[0].version} "
                f"and {built} west project(s) compiled into the image; {left_out} not fetched "
                f"left out; {unbuilt} fetched and not built, {tooling} package(s) of the tools "
                "in the workspace excluded")
        return out, line

    def _folder(self, comp: CheckComponent, projects: dict[str, str],
                root: Path) -> str | None:
        """The folder of a west project, a git submodule or a copied library
        in the workspace; None for anything else."""
        props = comp.properties or {}
        if "copied-source" in props:
            copied = (root / props["copied-source"]).resolve()
            return copied.relative_to(self.topdir).as_posix() \
                if copied.is_relative_to(self.topdir) else None
        if comp.ecosystem != "github":
            return None
        sub = props.get("git-submodule-path", "").strip("/")
        if sub:
            owners = [f for f in projects.values() if self._fetched(self.topdir / f / sub)]
            return f"{owners[0]}/{sub}" if owners else sub
        return projects.get(comp.name)

    @staticmethod
    def _fetched(folder: Path) -> bool:
        """A folder with content: ``west update`` or ``git submodule update``
        filled it (git leaves an empty folder for a submodule not fetched)."""
        return tree.is_dir(folder) and bool(tree.entries(folder))

    @staticmethod
    def _exclude(comp: CheckComponent, why: str, evidence: str) -> None:
        comp.scope, comp.scope_reason = "excluded", not_in_build_reason(why)
        comp.properties[NOT_IN_BUILD] = evidence


__all__ = ["TOOLING_WHY", "UNBUILT_WHY", "WORKSPACE_ONLY", "ZephyrBuild", "ZephyrImage"]
