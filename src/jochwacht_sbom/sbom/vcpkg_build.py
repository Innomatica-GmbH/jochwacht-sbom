"""What vcpkg installed for a build (Gitea #702, S4 of epic #706).

A ``vcpkg.json`` is a declaration: it names ports, not their versions (the
baseline decides), and some of them only for one platform. What was built is
what vcpkg installed. Measured 08.12.2026 on mosquitto 6e68a2b, configured
with vcpkg c424a39 (manifest mode, x64-linux, cmake 3.28.3):

- ``<installed>/vcpkg/status`` holds one entry per installed port, in the
  form of dpkg's status file: ``Package``, ``Version``, ``Port-Version``,
  ``Architecture`` (the triplet), ``Status: install ok installed``. A feature
  of a port is an entry of its own with ``Feature:`` and no version
  (``sqlite3[json1]``). vcpkg's own build scripts are ports too
  (``vcpkg-cmake``, ``vcpkg-make``): build tools, never shipped.
- ``<installed>/<triplet>/share/<port>/vcpkg.spdx.json`` (SPDX 2.3) names the
  port's licence (``licenseConcluded`` of ``SPDXRef-port``, Apache-2.0 for
  openssl 3.5.10).
- A port the manifest names only for another platform (``dlfcn-win32``,
  ``"platform": "windows"``) is not installed on Linux.
- The CMake build folder states where (``VCPKG_INSTALLED_DIR``), for which
  manifest (``VCPKG_MANIFEST_DIR``) and for which triplet
  (``VCPKG_TARGET_TRIPLET``) it installed; ports of another triplet are host
  tools. Recorded paths are absolute: they are placed onto the build folder
  and the sources found now, as #703 does (cmake_build_dir.py). Without a
  CMake build, ``vcpkg install`` writes ``<manifest folder>/vcpkg_installed``;
  its triplet is taken only when the status file names exactly one.

So a port the manifest names is, for a build that installed: installed (its
version, from the status file), or not in the build (build_folder.py).
Several installs for one manifest: installed in any is installed, a version
only when they agree, not in the build only when in none. Ports vcpkg
installed without the manifest naming them (what the ports themselves
depend on) belong to the build as well. Nothing is guessed: without an
install for the manifest nothing is decided.

Shared with the collector through ci/sync-twin.py: no suite-only code.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from jochwacht_sbom.core import tree
from jochwacht_sbom.core.file_limit import too_large

if TYPE_CHECKING:
    from collections.abc import Callable

INSTALLED = "vcpkg_installed"
STATUS = "vcpkg/status"
_KEYS = ("VCPKG_INSTALLED_DIR", "VCPKG_MANIFEST_DIR", "VCPKG_TARGET_TRIPLET",
         "CMAKE_CACHEFILE_DIR", "CMAKE_HOME_DIRECTORY")
_CACHE_LINE = re.compile(r"^([A-Za-z_][A-Za-z0-9_.+-]*):[A-Z]+=(.*)$")
#: vcpkg's own build scripts (vcpkg-cmake, vcpkg-make, vcpkg-tool-meson, ...)
_BUILD_SCRIPT = "vcpkg-"

FOUND, ABSENT, OPEN = "found", "absent", ""

#: resolved manifest folder -> where CMake build folders installed for it
#: (folder, label, triplet), noted by the CMake context (note_build) before the
#: manifests are read; the status file is read when a manifest asks
_FROM_BUILDS: dict[str, list[tuple[Path, str, str]]] = {}
#: VCPKG_INSTALLED_DIR as the cache wrote it -> (folder, label, triplet) now
#: (vcpkg_files.py: which port a library path of the cache belongs to)
BY_RECORDED: dict[str, tuple[Path, str, str]] = {}


@dataclass
class Port:
    name: str
    version: str
    port_version: str = ""


@dataclass
class Install:
    """One vcpkg install tree for one triplet."""

    folder: Path                     # the vcpkg_installed folder now
    label: str                       # "build/vcpkg_installed", never a path outside
    triplet: str
    ports: dict[str, Port] = field(default_factory=dict)   # lower-case name -> port

    @property
    def status(self) -> str:
        return f"{self.label}/{STATUS}"

    def licence(self, port: str) -> tuple[str, str]:
        """``(licence, file)`` the port's vcpkg.spdx.json concludes, or ("", "")."""
        spdx = self.folder / self.triplet / "share" / port / "vcpkg.spdx.json"
        if not tree.is_file(spdx) or not tree.readable(spdx) or too_large(spdx):
            return "", ""
        try:   # a customer's file: deep nesting is no crash (test_json_readers_guard)
            doc = json.loads(spdx.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError, RecursionError):
            return "", ""
        packages = doc.get("packages") if isinstance(doc, dict) else None
        for package in packages if isinstance(packages, list) else []:
            if isinstance(package, dict) and package.get("SPDXID") == "SPDXRef-port":
                licence = str(package.get("licenseConcluded") or "")
                if licence and licence not in ("NOASSERTION", "NONE"):
                    return licence, f"{self.label}/{self.triplet}/share/{port}/vcpkg.spdx.json"
        return "", ""


def _paragraphs(text: str) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for block in re.split(r"\n\s*\n", text):
        entry: dict[str, str] = {}
        for line in block.splitlines():
            key, sep, value = line.partition(":")
            if sep and key and not key.startswith((" ", "\t")):
                entry[key.strip()] = value.strip()
        if entry:
            out.append(entry)
    return out


def read_install(folder: Path, label: str, triplet: str = "") -> Install | None:
    """The ports installed in *folder* (a vcpkg_installed folder) for
    *triplet*; without one, the single triplet the status file names. None
    when there is no status file or the triplet is not stated."""
    status = folder / STATUS
    if not tree.is_file(status) or not tree.readable(status) or too_large(status):
        return None
    try:
        entries = _paragraphs(status.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return None
    ports = [e for e in entries if e.get("Package") and "Feature" not in e
             and e.get("Status", "").endswith(" installed") and e.get("Version")]
    if not triplet:
        triplets = {e.get("Architecture", "") for e in ports}
        if len(triplets) != 1 or "" in triplets:
            return None
        triplet = triplets.pop()
    install = Install(folder=folder, label=label, triplet=triplet)
    for e in ports:
        if e.get("Architecture") == triplet:
            install.ports[e["Package"].lower()] = Port(
                e["Package"], e["Version"], e.get("Port-Version", ""))
    return install


def _relative(path: str, base: str) -> str | None:
    """*path* relative to *base*, both as CMake wrote them; None outside."""
    from jochwacht_sbom.sbom.cmake_build_dir import _written

    if not path or not base:
        return None
    try:
        return _written(path).relative_to(_written(base)).as_posix()
    except ValueError:
        return None


def note_cmake_build(folder: Path, label: str, top: Path) -> None:
    """Record what the CMake build folder *folder* (``label``) installed with
    vcpkg, for the manifest it names (called by the CMake context)."""
    from jochwacht_sbom.sbom.cmake_build_dir import anchor

    cache = folder / "CMakeCache.txt"
    if not tree.is_file(cache) or not tree.readable(cache) or too_large(cache):
        return
    values: dict[str, str] = {}
    try:
        for line in cache.read_text(encoding="utf-8", errors="replace").splitlines():
            m = _CACHE_LINE.match(line)
            if m and m.group(1) in _KEYS:
                values[m.group(1)] = m.group(2).strip()
    except OSError:
        return
    installed = _relative(values.get("VCPKG_INSTALLED_DIR", ""),
                          values.get("CMAKE_CACHEFILE_DIR", ""))
    manifest = _relative(values.get("VCPKG_MANIFEST_DIR", ""),
                         values.get("CMAKE_HOME_DIRECTORY", ""))
    triplet = values.get("VCPKG_TARGET_TRIPLET", "")
    if installed is None or manifest is None or not triplet:
        return   # an install outside the build folder, or no vcpkg: nothing said
    home = anchor(folder, values.get("CMAKE_HOME_DIRECTORY", ""), top)
    try:
        key = str((home / manifest).resolve())
        where = (folder / installed).resolve()
    except (OSError, RuntimeError):
        return
    noted = _FROM_BUILDS.setdefault(key, [])
    spec = (where, f"{label}/{installed}" if label else installed, triplet)
    if all(f != where for f, _, _ in noted):
        noted.append(spec)
    BY_RECORDED[values["VCPKG_INSTALLED_DIR"]] = spec


def reset() -> None:
    """Forget the build folders noted (tests)."""
    _FROM_BUILDS.clear()
    BY_RECORDED.clear()


def installs_for(manifest: Path, root: Path | None = None) -> list[Install]:
    """The installs made for *manifest* (a vcpkg.json): by the CMake build
    folders read, and vcpkg's default ``vcpkg_installed`` beside it."""
    try:
        folder = manifest.parent.resolve()
    except (OSError, RuntimeError):
        return []
    found = [i for i in (read_install(f, label, triplet)
                         for f, label, triplet in _FROM_BUILDS.get(str(folder), []))
             if i is not None]
    beside = manifest.parent / INSTALLED
    if tree.is_dir(beside) and (root is None or tree.inside(beside, root)) and all(
            i.folder != beside.resolve() for i in found):
        base = root if root is not None else manifest.parent
        try:
            label = beside.resolve().relative_to(base.resolve()).as_posix()
        except ValueError:
            label = INSTALLED
        install = read_install(beside, label)
        if install is not None:
            found.append(install)
    return found


@dataclass
class Decision:
    state: str                       # FOUND, ABSENT or OPEN
    version: str = ""
    port_version: str = ""
    evidence: str = ""               # the file and entry, or the file saying "absent"
    why: str = ""                    # for ABSENT: the reason


def decide(installs: list[Install], name: str) -> Decision:
    """The decision of all installs for one manifest (see the module text)."""
    if not installs:
        return Decision(OPEN)
    key = name.lower()
    found = [(i, i.ports[key]) for i in installs if key in i.ports]
    if not found:
        triplets = ", ".join(sorted({i.triplet for i in installs}))
        return Decision(ABSENT, evidence=", ".join(i.status for i in installs),
                        why=f"vcpkg did not install it for {triplets}")
    versions = {(p.version, p.port_version) for _, p in found}
    if len(versions) != 1:
        return Decision(FOUND)
    port = found[0][1]
    evidence = "; ".join(f"{i.status}: {p.name} {p.version}" for i, p in found)
    return Decision(FOUND, port.version, port.port_version, evidence)


def unnamed_ports(installs: list[Install], named: set[str]) -> list[tuple[Install, Port]]:
    """Ports installed that the manifest does not name: what its ports depend
    on. vcpkg's own build scripts are left out; each port once."""
    out: dict[str, tuple[Install, Port]] = {}
    for install in installs:
        for key, port in sorted(install.ports.items()):
            if key not in named and not key.startswith(_BUILD_SCRIPT) and key not in out:
                out[key] = (install, port)
    return list(out.values())


def _mark(dep: Any, key: str, field_name: str, value: str) -> None:
    """A fact about *dep*: a property where the entry has them (the
    collector), else the suite's field of the same meaning."""
    props = getattr(dep, "properties", None)
    if isinstance(props, dict):
        props[key] = value
    elif field_name:
        setattr(dep, field_name, value)


def _licence(dep: Any, install: Install, port: str) -> None:
    if not dep.license:
        licence, origin = install.licence(port)
        if licence:
            dep.license, dep.license_origin = licence, origin


def apply(deps: list[Any], manifest: Path, purl: Callable[[str, str], str],
          new: Callable[..., Any]) -> list[Any]:
    """The entries of *manifest* (a vcpkg.json) as its install decides them,
    and the ports installed for them; *deps* unchanged without an install.
    *purl* makes the purl of a port and version, *new* an entry."""
    from jochwacht_sbom.sbom.build_folder import (
        EVIDENCE_VERSION,
        NOT_IN_BUILD,
        not_in_build_reason,
    )

    installs = installs_for(manifest)
    if not installs:
        return deps
    for dep in deps:
        decision = decide(installs, dep.name)
        if decision.state == FOUND:
            if decision.version:   # the build's version, no floor of the manifest
                dep.version, dep.purl = decision.version, purl(dep.name, decision.version)
                dep.source_kind = ""
                _mark(dep, EVIDENCE_VERSION, "version_evidence", decision.evidence)
                if decision.port_version:
                    _mark(dep, "vcpkg-port-version", "", decision.port_version)
            if dep.scope != "excluded":       # a feature for the tests stays excluded
                dep.scope, dep.condition = "required", ""
            install = next(i for i in installs if dep.name.lower() in i.ports)
            _licence(dep, install, install.ports[dep.name.lower()].name)
        elif decision.state == ABSENT and dep.scope != "excluded":
            dep.scope, dep.condition = "excluded", ""
            dep.scope_reason = not_in_build_reason(decision.why)
            _mark(dep, NOT_IN_BUILD, "not_in_build", decision.evidence)
    for install, port in unnamed_ports(installs, {d.name.lower() for d in deps}):
        deps.append(port_entry(install, port, purl, new, scope="required",
                               scope_reason="installed by vcpkg for a port of vcpkg.json"))
    return deps


def port_entry(install: Install, port: Port, purl: Callable[[str, str], str],
               new: Callable[..., Any], **fields: Any) -> Any:
    """The entry of an installed port: its version with the status file as
    evidence, its port version and licence."""
    from jochwacht_sbom.sbom.build_folder import EVIDENCE_VERSION

    dep = new(name=port.name, version=port.version, ecosystem="vcpkg",
              purl=purl(port.name, port.version), **fields)
    _mark(dep, EVIDENCE_VERSION, "version_evidence",
          f"{install.status}: {port.name} {port.version}")
    if port.port_version:
        _mark(dep, "vcpkg-port-version", "", port.port_version)
    _licence(dep, install, port.name)
    return dep


__all__ = ["ABSENT", "BY_RECORDED", "FOUND", "INSTALLED", "OPEN", "STATUS", "Decision",
           "Install", "Port", "apply", "decide", "installs_for", "note_cmake_build",
           "port_entry", "read_install", "reset", "unnamed_ports"]
