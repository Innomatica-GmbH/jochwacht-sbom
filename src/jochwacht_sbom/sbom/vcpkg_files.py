"""Which vcpkg port a library of the CMake cache belongs to (Gitea #702, S4
of epic #706; the fifth point of S5 #703).

A configured CMake build that took its libraries from vcpkg names them in
its cache: ``ARGON2_LIBRARY=<build>/vcpkg_installed/x64-linux/lib/libargon2.a``,
``cJSON_DIR=<build>/vcpkg_installed/x64-linux/share/cjson``. vcpkg writes for
every port the files it installed, ``<installed>/vcpkg/info/<port>_<version>_
<triplet>.list`` (measured on mosquitto 6e68a2b with vcpkg c424a39:
``x64-linux/lib/libargon2.a`` in ``argon2_20190702_x64-linux.list``). So a
``find_package`` whose cache entries name files of exactly one port is that
port: one entry, with the port's name, version and evidence, not a second
``pkg:generic`` row beside it. Only files and a port's own ``share/<port>``
folder count: ``include/`` holds the headers of every port and decides
nothing. Entries naming files of two ports, or none: nothing is decided.

Where the build uses a port decides, not the manifest that installs it:
mosquitto finds CUnit only in ``test/unit/CMakeLists.txt``, test material,
while its vcpkg.json names cunit for the whole project. A port the build
finds outside test material is in the product; one it finds only there is
not (:func:`used_where`). A port without a CMake use keeps the manifest's word.

Shared with the collector through ci/sync-twin.py: no suite-only code.
"""

from __future__ import annotations

import posixpath
import re
from typing import Any

from jochwacht_sbom.core import tree
from jochwacht_sbom.core.file_limit import too_large
from jochwacht_sbom.sbom.vcpkg_build import BY_RECORDED, Install, Port, read_install

#: ``source_kind`` of the entry a CMake find of a port becomes
FROM_CMAKE = "cmake"

_DETAIL = re.compile(r"\[([^\]]*)\]")
_LIST = re.compile(r"^(?P<port>[a-z0-9-]+)_(?P<version>.+)_(?P<triplet>[^_]+)\.list$")


def owners(install: Install) -> dict[str, str]:
    """``<triplet>/lib/libargon2.a`` -> ``argon2``, and ``<triplet>/share/<port>``
    -> ``<port>``, from the install's ``vcpkg/info/*.list``."""
    out: dict[str, str] = {}
    info = install.folder / "vcpkg" / "info"
    for listed in sorted(info.glob(f"*_{install.triplet}.list")) if tree.is_dir(info) else []:
        m = _LIST.match(listed.name)
        if not m or not tree.readable(listed) or too_large(listed):
            continue
        try:
            lines = listed.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            if line and not line.endswith("/"):
                out[line] = m["port"]
        out[f"{install.triplet}/share/{m['port']}"] = m["port"]
    return out


def _paths(value: str) -> list[str]:
    """The paths a cache value names: ``[a][b]`` of FIND_PACKAGE_MESSAGE_DETAILS,
    a ``;`` list, or one path."""
    raw = _DETAIL.findall(value) or value.split(";")
    return [posixpath.normpath(p.strip()) for p in raw if p.strip().startswith(("/", "\\"))
            or re.match(r"^[A-Za-z]:[/\\]", p.strip())]


def port_of(name: str, cache: dict[str, str]) -> tuple[Install, Port] | None:
    """The installed port the cache entries of ``find_package(name)`` name
    files of, when exactly one; else None."""
    prefixes = (f"{name}_", f"{name.upper()}_", f"FIND_PACKAGE_MESSAGE_DETAILS_{name}")
    found: dict[str, tuple[Install, Port]] = {}
    for key, value in cache.items():
        if not key.startswith(prefixes):
            continue
        for path in _paths(value):
            for recorded, (folder, label, triplet) in BY_RECORDED.items():
                base = posixpath.normpath(recorded.replace("\\", "/"))
                if not path.replace("\\", "/").startswith(base + "/"):
                    continue
                install = read_install(folder, label, triplet)
                if install is None:
                    continue
                port = owners(install).get(path.replace("\\", "/")[len(base) + 1:])
                if port and port in install.ports:
                    found[port] = (install, install.ports[port])
    return next(iter(found.values())) if len(found) == 1 else None


def used_where(deps: list[Any]) -> list[Any]:
    """The scope of a port the CMake build finds: in the product when one of
    its finds lies outside test material, else excluded as the finds are;
    every entry of the port says the same before entries are merged."""
    finds: dict[tuple[str, str], list[Any]] = {}
    for dep in deps:
        if dep.ecosystem == "vcpkg" and dep.source_kind == FROM_CMAKE:
            finds.setdefault((dep.name.lower(), dep.version), []).append(dep)
    for dep in deps:
        uses = finds.get((dep.name.lower(), dep.version)) if dep.ecosystem == "vcpkg" else None
        if not uses or dep.scope == "excluded" and dep.source_kind != FROM_CMAKE:
            continue      # no find of it, or the build did not install it
        shipped = [u for u in uses if u.scope != "excluded"]
        decider = shipped[0] if shipped else uses[0]
        dep.scope, dep.scope_reason = decider.scope, decider.scope_reason
    return deps


__all__ = ["FROM_CMAKE", "owners", "port_of", "used_where"]
