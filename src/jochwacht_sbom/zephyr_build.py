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
same. Every Zephyr build folder found is read; what one of them compiled is in
the image. Without such a build folder nothing changes, and the output says
that the workspace was read, not the image. A build that does not state what
it compiled (an image of ``domains.yaml`` missing, ``compile_commands.json``
unreadable, or naming nothing of the workspace) is not guessed from: the bill
stays the workspace's, and the output says why.
"""

from __future__ import annotations

import json
import os
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

import yaml

from jochwacht_sbom.core import tree
from jochwacht_sbom.sbom.build_folder import EVIDENCE_VERSION, NOT_IN_BUILD, not_in_build_reason
from jochwacht_sbom.west_workspace import WestWorkspace
from jochwacht_sbom.west_workspace import text as _text

if TYPE_CHECKING:
    from collections.abc import Callable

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
UNREAD = ("Zephyr build at {label} not read: {why}; the bill lists the west workspace "
          "(west.yml, the lockfiles of its tools), not the image")


def _cache_value(cache: str, name: str) -> str:
    m = re.search(rf"^{re.escape(name)}:[A-Z]+=(.*)$", cache, re.M)
    return m.group(1).strip() if m else ""


@dataclass
class ZephyrImage:
    """One image of the build: its folder, what it compiled, its kernel version.
    ``missing`` says what of it could not be read."""

    folder: Path
    label: str
    zephyr_base: str          # as recorded by the build
    compiled: set[str]        # recorded absolute paths: sources and include folders
    version: str = ""
    build_version: str = ""
    missing: str = ""

    @classmethod
    def read(cls, folder: Path, label: str) -> ZephyrImage | None:
        """The image built in *folder*; None when it is no Zephyr image folder."""
        base = _cache_value(_text(folder / "CMakeCache.txt"), "ZEPHYR_BASE")
        if not base:
            return None
        version_h = _text(folder / _VERSION_H)
        kernel = _KERNEL_VERSION.search(version_h)
        build = _BUILD_VERSION.search(version_h)
        compiled = cls._compiled(folder / "compile_commands.json")
        missing = ("no compile_commands.json with entries" if not compiled
                   else "" if kernel else f"no KERNEL_VERSION_STRING in {_VERSION_H.as_posix()}")
        return cls(folder, label, base.rstrip("/"), compiled,
                   kernel.group(1) if kernel else "", build.group(1) if build else "", missing)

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
    """The Zephyr builds found and the west workspace they came from."""

    label: str
    images: list[ZephyrImage]
    workspace: WestWorkspace
    built: set[str] = field(default_factory=set)   # folders relative to topdir
    unread: str = ""          # why the builds say nothing to go by; "" = read

    @classmethod
    def find(cls, root: Path, cache_files: list[str],
             build_dir: Path | None) -> ZephyrBuild | None:
        """The Zephyr builds among the build folders found (CMakeCache.txt
        inside *root*) and the one given with ``--build-dir``, together."""
        folders = [(root / f).parent for f in cache_files]
        if build_dir is not None:
            folders.insert(0, build_dir)
        # --build-dir inside the scanned folder is one of them: read once
        folders = list({f.resolve(): f for f in reversed(folders)}.values())[::-1]
        images: list[ZephyrImage] = []
        labels: list[str] = []
        missing: list[str] = []
        for folder in folders:
            label = ("<--build-dir>" if build_dir is not None and folder == build_dir
                     else folder.relative_to(root).as_posix() if tree.inside(folder, root)
                     else folder.name)
            found, lost = cls._images(folder, label)
            if found or lost:
                labels.append(label)
                images += found
                missing += lost
        workspace = WestWorkspace.around(*(i.folder for i in images), root)
        if not images or workspace is None:
            return None
        build = cls(", ".join(labels), images, workspace)
        # builds of several west workspaces: which one fetched what is not
        # one question; nothing is guessed
        others = {w.topdir for w in (WestWorkspace.around(i.folder) for i in images) if w}
        if len(others | {workspace.topdir}) > 1:
            build.unread = UNREAD.format(label=build.label,
                                         why="the builds come from several west workspaces")
            return build
        build.built = build._built_folders()
        missing += [f"{i.label}: {i.missing}" for i in images if i.missing]
        missing += [f"{i.label}: compile_commands.json names no file of {workspace.zephyr_base}"
                    for i in images if not i.missing and not build._compiled_zephyr(i)]
        if missing:
            build.unread = UNREAD.format(label=build.label, why="; ".join(missing))
        return build

    @staticmethod
    def _images(folder: Path, label: str) -> tuple[list[ZephyrImage], list[str]]:
        """The images of a build folder (each image of a sysbuild's
        ``domains.yaml``, else the folder itself) and those not found."""
        try:
            domains = yaml.safe_load(_text(folder / "domains.yaml") or "{}")
        except yaml.YAMLError:
            domains = {}
        names = [str(d.get("name")) for d in (domains or {}).get("domains") or []
                 if isinstance(d, dict) and d.get("name")] if isinstance(domains, dict) else []
        if not names:
            image = ZephyrImage.read(folder, label)
            return ([image] if image else []), []
        found = {n: ZephyrImage.read(folder / n, f"{label}/{n}") for n in names}
        return ([i for i in found.values() if i is not None],
                [f"{label}/{n}: image of domains.yaml without its build" for n, i in found.items()
                 if i is None])

    def _recorded_top(self, image: ZephyrImage) -> str:
        """The west workspace where the build ran, as the build recorded it."""
        rel = self.workspace.zephyr_base
        base = image.zephyr_base
        return base[: -len(rel)].rstrip("/") if rel and base.endswith("/" + rel) \
            else os.path.dirname(base)

    def _relative(self, image: ZephyrImage) -> set[str]:
        top = self._recorded_top(image) + "/"
        return {p[len(top):] for p in image.compiled if p.startswith(top)}

    def _built_folders(self) -> set[str]:
        """Every compiled path, relative to the workspace the build ran in."""
        out: set[str] = set()
        for image in self.images:
            out |= self._relative(image)
        return out

    def _compiled_zephyr(self, image: ZephyrImage) -> bool:
        folder = self.workspace.zephyr_base
        return any(p == folder or p.startswith(folder + "/") for p in self._relative(image))

    def compiled(self, folder: str) -> bool:
        """Did an image compile a source or include a folder below *folder*?"""
        folder = folder.strip("/")
        return any(p == folder or p.startswith(folder + "/") for p in self.built)

    def kernel(self) -> list[CheckComponent]:
        """Zephyr itself, with the version each image was built from."""
        from jochwacht_sbom.payload import CheckComponent

        out: dict[str, CheckComponent] = {}
        for image in self.images:
            version = image.version
            tag = f"v{version}"
            release = image.build_version == tag      # built from the release tag
            key = version if release else f"{version} {image.build_version}"
            out.setdefault(key, CheckComponent(
                name="zephyr", version=version, ecosystem="github" if release else "generic",
                source_type="build-file",
                local_purl=(f"pkg:github/zephyrproject-rtos/zephyr@{tag}" if release
                            else f"pkg:generic/zephyr@{version}"),
                local_cpe=f"cpe:2.3:o:zephyrproject:zephyr:{version}:*:*:*:*:*:*:*",
                scope="required",
                properties={EVIDENCE_VERSION: f"{image.label}/{_VERSION_H.as_posix()}: "
                                              "KERNEL_VERSION_STRING"}))
        return list(out.values())

    def apply(self, comps: list[CheckComponent], root: Path,
              found_in: Callable[[CheckComponent], set[str]]) -> tuple[list[CheckComponent], str]:
        """*comps* (found in the scanned folder *root*; *found_in* names the
        folders of the files naming each) as the image has them, and the line
        saying what was read."""
        projects = self.workspace.projects()
        evidence = ", ".join(f"{i.label}/compile_commands.json" for i in self.images)
        out: list[CheckComponent] = self.kernel()
        left_out = unbuilt = tooling = 0
        stated: set[str] = set()          # west projects that state their version
        copies: dict[int, str] = {}       # copied libraries and their folders
        for comp in comps:
            props = comp.properties or {}
            if comp.name.lower() == "zephyr" and comp.ecosystem in ("cmake", "github") \
                    and "git-submodule-path" not in props:
                continue                       # find_package(Zephyr), the west project: above
            folder = self._folder(comp, projects, root, found_in(comp))
            if folder is not None:
                if not self.workspace.fetched(folder):
                    left_out += 1              # not fetched: no part of anything
                    continue
                if not self.compiled(folder):
                    unbuilt += self._exclude(comp, UNBUILT_WHY, evidence)
                if comp.ecosystem == "github" and "git-submodule-path" not in props \
                        and folder in projects.values() and self._stated(comp, folder):
                    stated.add(folder)
            if "copied-source" in props:
                copies[id(comp)] = folder or ""
            elif self._tooling(comp, found_in(comp)):
                tooling += self._exclude(comp, TOOLING_WHY, evidence)
            out.append(comp)
        # the copy of a west project that states itself is that project: one row
        out = [c for c in out if copies.get(id(c)) not in stated]
        names = ", ".join(i.label.rsplit("/", 1)[-1] for i in self.images)
        built = sum(1 for f in projects.values() if self.compiled(f))
        versions = ", ".join(sorted({i.version for i in self.images}))
        line = (f"Zephyr build at {self.label} (images: {names}): zephyr {versions} "
                f"and {built} west project(s) compiled into the image; {left_out} not fetched "
                f"left out; {unbuilt} fetched and not built, {tooling} package(s) of the tools "
                "in the workspace excluded")
        return out, line

    def _tooling(self, comp: CheckComponent, folders: set[str]) -> bool:
        """A package of a package manager file inside the west workspace."""
        return (comp.source_type in ("lockfile", "manifest")
                and comp.ecosystem not in _SOURCE_ECOSYSTEMS
                and "copied-source" not in (comp.properties or {})
                and bool(folders) and all(f and self.workspace.holds(f) for f in folders))

    def _folder(self, comp: CheckComponent, projects: dict[str, str], root: Path,
                folders: set[str]) -> str | None:
        """The folder of a west project, a git submodule or a copied library
        in the workspace, relative to it; None for anything else."""
        props = comp.properties or {}
        top = self.workspace.topdir
        if "copied-source" in props:
            copied = (root / props["copied-source"]).resolve()
            return copied.relative_to(top).as_posix() if copied.is_relative_to(top) else None
        if comp.ecosystem != "github":
            return None
        sub = props.get("git-submodule-path", "").strip("/")
        if not sub:
            return projects.get(comp.name)
        # the folder of the .gitmodules naming it, else the repository holding it
        places = [Path(f, sub).relative_to(top).as_posix() for f in sorted(folders)
                  if f and self.workspace.holds(f)]
        places += [f"{repo}/{sub}" for repo in self.workspace.repositories()
                   if tree.is_dir(top / repo / sub)]
        return next((p for p in places if self.workspace.fetched(p)),
                    places[0] if places else None)

    def _stated(self, comp: CheckComponent, folder: str) -> bool:
        """The version, CPE and purl a west project states of itself, in
        place of the commit west pinned (tf-psa-crypto 1.1.1, not 765af96…)."""
        cpe, purl = self.workspace.references(folder)
        if not cpe:
            return False
        if comp.version:
            comp.properties.setdefault("git-commit", comp.version)
        comp.version, comp.local_cpe = cpe.split(":")[5], cpe
        comp.local_purl = purl or comp.local_purl
        comp.properties[EVIDENCE_VERSION] = (f"{folder}/zephyr/module.yml: "
                                             "security.external-references")
        return True

    @staticmethod
    def _exclude(comp: CheckComponent, why: str, evidence: str) -> bool:
        """Mark *comp* not in the build; False when another reason already
        excludes it (that reason stays)."""
        if comp.scope == "excluded":
            return False
        comp.scope, comp.scope_reason = "excluded", not_in_build_reason(why)
        comp.properties[NOT_IN_BUILD] = evidence
        return True


__all__ = ["TOOLING_WHY", "UNBUILT_WHY", "UNREAD", "WORKSPACE_ONLY", "ZephyrBuild", "ZephyrImage"]
