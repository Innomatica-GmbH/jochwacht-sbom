"""Dependency scanner — detects dependencies from lockfiles and manifests.

Supports:
- conan.lock / conanfile.txt  (C/C++ via Conan)
- requirements.txt            (Python pip)
- pyproject.toml              (Python — PEP 621/735 + Poetry; skipped when a lockfile exists)
- poetry.lock                 (Python Poetry)
- uv.lock                     (Python uv — resolved workspace closure)
- Pipfile.lock                (Python Pipenv)
- vcpkg.json                  (C/C++ vcpkg)
- CMakeLists.txt              (CMake FetchContent/find_package, best-effort)
- Cargo.lock                  (Rust Cargo)
- package-lock.json           (npm)
- yarn.lock                   (Yarn Classic)
- pnpm-lock.yaml              (pnpm)
- gradle.lockfile             (Gradle)
- pom.xml                     (Maven)
- go.sum                      (Go Modules)
- alire.lock                  (Ada/SPARK Alire)
- jochwacht-deps.yaml          (manual declaration for proprietary libs)
- *.hwh / *.xci / *.tcl       (FPGA IP cores — Vivado IP-XACT VLNV, Libero
                               core_vlnv, Quartus *_hw.tcl; matched by suffix)
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
import shutil
import stat as stat_mod
import subprocess
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import quote

import yaml
from pydantic import BaseModel, Field

from jochwacht_sbom import filenames as file_names
from jochwacht_sbom.core import tree, xmlsafe
from jochwacht_sbom.core.file_limit import MAX_BUILD_FILE, note_skipped, too_large
from jochwacht_sbom.core.log import get_logger
from jochwacht_sbom.core.xmlsafe import Element, ParseError
from jochwacht_sbom.diagnosis import record_failure
from jochwacht_sbom.sbom import markers as markers_mod
from jochwacht_sbom.sbom.cmake_conditions import (
    CMakeContext,
    build_cmake_context,
    find_packages,
    version_from_cache,
)

if TYPE_CHECKING:  # pragma: no cover - typing only
    from jochwacht_sbom.sbom.markers import TargetEnv

logger = get_logger(__name__)


def _not_understood(path: Path, why: object) -> None:
    """#300: a file a reader could not understand is named at the end of the
    run ("Bill incomplete"), never only in a line in the middle."""
    logger.warning("Failed to parse %s: %s", path, why)
    tree.note_not_understood(path, str(why).splitlines()[0][:200] if str(why) else "")


# ---------------------------------------------------------------------------
# Dependency model
# ---------------------------------------------------------------------------

_RANGE_CHARS = re.compile(r"[\^~<>=*|,]|\s")


def is_version_range(version: str) -> bool:
    """True when *version* is a declaration range, not a concrete version.

    ``^4.18.0``, ``~6.5.2``, ``>=2.0``, ``1.2 || 2.0``, ``4.x``, ``*`` —
    CycloneDX demands a concrete version; a range in that field is a
    false statement an assessor cannot check.
    """
    v = version.strip()
    if not v:
        return False
    return bool(_RANGE_CHARS.search(v)) or v.endswith(".x") or v.lower() in ("x", "latest")


class Dependency(BaseModel):
    """A single software dependency detected by scanning.

    Base fields cover CycloneDX / SPDX identity. The trailing block of fields
    carry BSI TR-03183-2 v2.1.0 specific metadata and stay ``None`` when no
    scanner / enricher has populated them yet — this keeps every existing
    scanner backward compatible.
    """

    name: str
    version: str
    ecosystem: str  # conan, pypi, cmake, vcpkg, manual
    #: True for a NESTED npm copy (node_modules/a/node_modules/b): it
    #: is installed and belongs in the SBOM, but it must never be
    #: compared against the project's own declaration — that invented
    #: the "globals 14.0.0 erfüllt ^15.12.0 nicht"-conflict.
    nested: bool = False
    #: The DECLARED range when no resolved version exists ("^4.18.0",
    #: "~6.5.2", ">=2.0"). A range is a wish, not a version — it never
    #: goes into the CycloneDX version field; the generator
    #: emits it as the property ``jochwacht:declared-range`` instead.
    declared_range: str = ""
    license: str | None = None
    supplier: str | None = None
    purl: str | None = None
    cpe: str | None = None
    description: str | None = None
    #: Go only: True when the versions could not be resolved to the LINKED
    #: set (no toolchain / no buildable package / error) and the scan fell
    #: back to go.sum, which lists ALL versions including superseded ones.
    #: The collector carries this into the payload so the server records the
    #: note.
    versions_unresolved: bool = False
    #: Why go could not give the linked set, for the customer's output only
    #: ("" = no toolchain or no go.mod, nothing to say). Never uploaded.
    versions_unresolved_why: str = Field(default="", exclude=True)
    # Provenance class of the version: "" = resolved/pinned (lockfile or
    # exact pin), "manifest" = a constraint-derived minimum from a manifest
    # (pyproject `>=`, requirements `>=`, CMake find_package). Manifest
    # versions lose against a resolved version of the same package
    # (see prefer_locked) — they are floors, not facts.
    source_kind: str = ""
    # CycloneDX component.scope ("required" | "optional" | "excluded"),
    # "" = unknown. npm lockfile v2/v3 marks pure build tooling with
    # dev/devOptional → "excluded" (never ships in the artefact); this is
    # SBOM honesty, NOT a query filter — dev components are still checked
    # for vulnerabilities.
    scope: str = ""
    #: Why ``scope`` was set, when the lockfile alone does not show it —
    #: today: a PEP 508 marker that is false for every declared target
    #: environment. Travels into the bill as a property.
    scope_reason: str = ""
    #: The PEP 508 markers of this resolution, as the lockfile wrote them.
    markers: tuple[str, ...] = Field(default_factory=tuple)
    #: Why a marker could NOT be decided, when the resolution is therefore
    #: counted as shipped. Kept apart from ``scope_reason``: a component
    #: that ships must not carry a "not-shipped-reason".
    marker_note: str = ""
    # True only for entries the customer wrote into jochwacht-deps.yaml.
    # A declaration is authoritative (its supplier/license/purl/cpe were
    # stated on purpose, they beat anything a database could guess) and,
    # for the check collector, it is the ONLY class of component whose
    # metadata may travel in the payload.
    declared: bool = False
    #: Version of the DISTRIBUTION package the build links against
    #: (``3.0.13-0ubuntu3.15``) — the patch level that decides which CVEs
    #: are actually fixed (Reihe 19, Increment 2). Upstream stays in
    #: ``version``; both are shown, neither replaces the other.
    distro_version: str = ""
    #: Where the system resolver got its answer ("pkg-config (Host)" /
    #: "pkg-config (Sysroot)"), "" when nothing was resolved.
    resolved_from: str = ""
    #: Distribution SOURCE package (dpkg ${source:Package}: "openssl", not
    #: "libssl-dev") — OSV Ubuntu/Debian advisories key by it (Rest 1).
    distro_source: str = ""
    #: OSV ecosystem of the resolving system ("Ubuntu:24.04") — the distro
    #: view whose advisories decide the shipped patch level.
    distro_ecosystem: str = ""
    #: A CMake find_package guarded by an off-by-default option() is an
    #: ALTERNATIVE, not a present component. When set, this
    #: carries the plain-text guard ("nur bei: PAHO_WITH_LIBRESSL") and the
    #: entry must never be reported as confirmed — the customer decides
    #: which backend they build. Empty for unconditional dependencies.
    condition: str = ""
    #: #523: several conditions, each its own jochwacht:condition in the bill
    #: (a PlatformIO library for some boards: env:<board> each); then
    #: ``condition`` is their plain-text join, for the run and the upload.
    conditions: list[str] = Field(default_factory=list)

    # ------------------------------------------------------------------
    # BSI TR-03183-2 v2.1.0 metadata (all optional, populated on demand)
    # ------------------------------------------------------------------
    # Hash of the deployable component. BSI mandates SHA-512 explicitly;
    # we accept the raw hex digest here.
    hash_sha512: str | None = None
    # Hash of the source form, when distinct from the deployable (optional per TR).
    hash_source_sha512: str | None = None
    # Filename of the component artefact on disk (required per TR §5).
    filename: str | None = None
    # Component creator, either an RFC 5322 email or a URL (required per TR §5).
    creator: str | None = None
    # Classification properties (required per TR §5; default to ``None`` = unknown).
    is_executable: bool | None = None
    is_archive: bool | None = None
    is_structured: bool | None = None
    # Source code URI (optional per TR §5).
    source_uri: str | None = None
    # URI of deployable form (optional per TR §5).
    deployable_uri: str | None = None
    # URL of security.txt (RFC 9116) (optional per TR §5).
    security_txt_url: str | None = None
    # Effective licence distinct from declared licences (optional per TR §5).
    effective_license: str | None = None
    # List of component names this component DEPENDS_ON (for BSI-relationship).
    dependencies: list[str] | None = None
    #: Further facts of the reader as ``jochwacht:<key>`` properties of the
    #: component (e.g. ``vcpkg-port-version``): kept apart from the version,
    #: so a version stays comparable.
    properties: dict[str, str] = Field(default_factory=dict)
    #: True when the same component was shipped (or optional) in one place
    #: and test/dev material in another, and the stronger role was kept (#318).
    #: Counted for the output; never uploaded.
    scope_raised: bool = Field(default=False, exclude=True)
    #: npm folder names this package was installed under (aliases,
    #: overrides), one per lockfile entry, merged copies included (#318).
    aliases: list[str] = Field(default_factory=list, exclude=True)
    #: The file a licence or checksum was read from (#319): the property
    #: jochwacht:evidence:license names it.
    license_origin: str = Field(default="", exclude=True)
    #: Checksums the lockfile states, CycloneDX algorithm → hex (#319).
    hashes: dict[str, str] = Field(default_factory=dict, exclude=True)
    #: A Python lockfile states a checksum per file (several wheels, no
    #: sdist) but none for the package as a whole: how many (0.22.0-a).
    file_hashes: int = Field(default=0, exclude=True)
    #: #510: those checksums name no file (requirements --hash, Pipfile.lock):
    #: which one is an sdist, which a wheel, is not stated
    file_hashes_unnamed: bool = Field(default=False, exclude=True)


def _make_purl(ecosystem: str, name: str, version: str) -> str:
    """Build a Package URL string."""
    type_map = {
        "conan": "conan",
        "pypi": "pypi",
        "vcpkg": "vcpkg",
        "cmake": "generic",
        "meson": "generic",
        "autotools": "generic",
        "configure": "generic",
        "make": "generic",
        "manual": "generic",
        "cargo": "cargo",
        "npm": "npm",
        "golang": "golang",
        "maven": "maven",
        "gradle": "maven",
        "alire": "alire",
        "nuget": "nuget",
        "composer": "composer",
    }
    purl_type = type_map.get(ecosystem, "generic")

    if ecosystem == "pypi":
        # PURL names are lowercase for pypi
        purl_name = name.lower().replace("_", "-")
    elif ecosystem == "npm":
        # Scoped packages: @scope/name → %40scope/name
        purl_name = quote(name, safe="/")
    elif ecosystem == "golang":
        # A module path is namespace and name: the slashes stay, as the purl
        # specification writes it (pkg:golang/github.com/miekg/dns@1.1.58, #368).
        purl_name = quote(name, safe="/")
    elif ecosystem in ("maven", "gradle"):
        # Maven: group/artifact (name should already contain the slash)
        purl_name = name
    else:
        purl_name = name

    # No version, no "@": "pkg:npm/express@" is not a valid purl, and a
    # range there would be a false statement.
    if not version or version == "*" or is_version_range(version):
        return f"pkg:{purl_type}/{purl_name}"
    return f"pkg:{purl_type}/{purl_name}@{version}"


# ---------------------------------------------------------------------------
# Individual scanners
# ---------------------------------------------------------------------------

#: A Conan reference: ``name/version[@user/channel][#rrev][%timestamp]``.
_CONAN_REF = re.compile(
    r"(?P<name>[^/@#%\s]+)/(?P<version>[^@#%\s]+)"
    r"(?:@(?P<user>[^/#%\s]+)/(?P<channel>[^#%\s]+))?"
    r"(?:#(?P<rrev>[^#%\s]+))?(?:%(?P<ts>\S+))?")


#: "name/[range]", "name/[range]@user", "name/[range]@user/channel" (#493)
_CONAN_RANGE = re.compile(
    r"(?P<name>[^/@#%\s\[]+)/\[(?P<range>[^\]]*)\]"
    r"(?:@(?P<user>[^/#%\s]+)(?:/(?P<channel>[^#%\s]+))?)?(?:#\S+)?")


def conan_dependency(ref: str) -> Dependency | None:
    """A Conan reference as a component: the version without ``@user/channel``
    and revision; user, channel and the recipe revision as purl qualifiers
    (``pkg:conan/zlib@1.2.11?channel=stable&rrev=…&user=conan``, keys sorted
    as the purl specification asks). ``_/_`` is Conan's "no user/channel"."""
    ranged = _CONAN_RANGE.fullmatch(ref.strip())
    if ranged:
        # #493: a range is no version (coz "libelfin/[>=0.3]", masl
        # "xtuml_sql/[>=1.0 <2]@xtuml" stood as the version "[>=0.3]"): the
        # version stays open, the range is declared_range, @user/channel stay
        # purl qualifiers as for a plain reference
        qual = {k: ranged[k] for k in ("user", "channel") if ranged[k] and ranged[k] != "_"}
        purl = f"pkg:conan/{ranged['name']}"
        if qual:
            purl += "?" + "&".join(f"{k}={quote(v, safe='')}" for k, v in sorted(qual.items()))
        return Dependency(name=ranged["name"], version="", ecosystem="conan", purl=purl,
                          declared_range=ranged["range"].strip())
    m = _CONAN_REF.fullmatch(ref.strip())
    if not m:
        # Not a plain reference: name and what stands as version, as before.
        name, _, rest = ref.strip().partition("/")
        version = rest.split("@")[0].split("#")[0].strip()
        if not name or not version:
            return None
        return Dependency(name=name, version=version, ecosystem="conan",
                          purl=_make_purl("conan", name, version))
    name, version = m["name"], m["version"]
    qualifiers: dict[str, str] = {}
    if m["user"] and m["user"] != "_":
        qualifiers["user"] = m["user"]
    if m["channel"] and m["channel"] != "_":
        qualifiers["channel"] = m["channel"]
    if m["rrev"]:
        qualifiers["rrev"] = m["rrev"]
    purl = _make_purl("conan", name, version)
    if qualifiers and "@" in purl:
        purl += "?" + "&".join(f"{k}={quote(v, safe='')}" for k, v in sorted(qualifiers.items()))
    return Dependency(name=name, version=version, ecosystem="conan", purl=purl)


def scan_conan_lock(path: Path) -> list[Dependency]:
    """Parse a Conan 2.x conan.lock (JSON, lock version 0.5) file."""
    deps: list[Dependency] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        _not_understood(path, exc)
        return deps

    if not isinstance(data, dict):
        # A JSON file whose top level is not an object is not this manifest:
        # measured on grpc (16.09.2026), examples/node/package.json holds a
        # STRING ("these examples have moved"). json.loads succeeds, and the
        # reader then crashed with AttributeError on data.get. Say it in the
        # same words as a parse failure, so it is visible, and carry on.
        _not_understood(path, f"top level is {type(data).__name__}, not an object")
        return deps

    # Conan 2.x lock format: {"requires": ["zlib/1.3.1#hash%time", ...],
    # "build_requires": [...]}
    for section in ("requires", "build_requires"):
        refs = data.get(section, [])
        for ref in refs if isinstance(refs, list) else []:
            dep = conan_dependency(ref) if isinstance(ref, str) else None
            if dep is not None:
                deps.append(dep)

    logger.info("Found %d dependencies in %s", len(deps), path)
    return deps


#: The sections of conanfile.txt that require packages, and why a section
#: does not ship (#493): [build_requires] is Conan 1's name of [tool_requires].
_CONAN_SECTIONS = {
    "[requires]": "",
    "[build_requires]": "a tool to build with, not shipped",
    "[tool_requires]": "a tool to build with, not shipped",
    "[test_requires]": "needed for tests only, not shipped",
}


def scan_conanfile_txt(path: Path) -> list[Dependency]:
    """Parse a conanfile.txt [requires] section."""
    deps: list[Dependency] = []
    in_requires = False
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        logger.warning("Failed to read %s: %s", path, exc)
        return deps

    section = ""
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if stripped.startswith("["):
            section = stripped.lower()
            in_requires = section in _CONAN_SECTIONS
            continue
        if in_requires and "/" in stripped:
            dep = conan_dependency(stripped.split("#", 1)[0].strip()
                                   if " #" in stripped else stripped)
            if dep is not None:
                # #493: what only building or testing needs is not shipped
                if _CONAN_SECTIONS[section]:
                    dep.scope = "excluded"
                    dep.scope_reason = f"conanfile.txt {section}: {_CONAN_SECTIONS[section]}"
                deps.append(dep)

    logger.info("Found %d dependencies in %s", len(deps), path)
    return deps


def scan_conanfile_py(path: Path) -> list[Dependency]:
    """A Conan recipe, read statically (#500, :mod:`.conan_recipe`): never
    executed. Literal requirements become components with the roles of
    conanfile.txt (#493); one below an ``if`` is optional with its guard as
    the condition. What the recipe computes in Python is counted and named
    at the end of the run."""
    from jochwacht_sbom.sbom import conan_recipe

    try:
        recipe = conan_recipe.read_file(path)
    except (SyntaxError, ValueError, OSError, UnicodeDecodeError) as exc:
        _not_understood(path, exc)
        return []
    deps: list[Dependency] = []
    for req in recipe.requirements:
        dep = conan_dependency(req.ref)
        if dep is None:
            recipe.dynamic += 1
            continue
        why = conan_recipe.ROLES[req.role]
        if why:
            dep.scope = "excluded"
            dep.scope_reason = f"conanfile.py {req.role}: {why}"
        elif req.condition:
            dep.scope = "optional"
            dep.condition = f"conanfile.py: {req.condition}"
        deps.append(dep)
    if recipe.dynamic:
        tree.note_not_understood(
            path, f"{recipe.dynamic} requirement(s) computed in Python, not read")
    logger.info("Found %d dependencies in %s", len(deps), path)
    return deps


#: ``-r FILE`` / ``--requirement FILE`` (pip): another requirements file.
_REQ_INCLUDE = re.compile(r"^(?:-r|--requirement)(?:\s*=\s*|\s+)(\S+)$")


def scan_requirements_txt(
    path: Path, *, target_envs: list[TargetEnv] | None = None,
    root: Path | None = None, _seen: set[str] | None = None,
) -> list[Dependency]:
    """Parse a pip requirements.txt file.

    A line may carry a PEP 508 marker after a semicolon
    (``onnx==1.19.0 ; python_version >= "3.13"``). With declared target
    environments a line no target can reach is marked ``scope="excluded"``
    with a reason instead of being listed as shipped. Without them nothing
    is evaluated and the output is unchanged.

    ``-r FILE`` is read as pip reads it (#300, pinterest/querybook:
    ``-r requirements/base.txt``, ``-r requirements/dev.txt``), inside
    *root* (the scanned folder; without it the file's own folder), each file
    once. A file whose name says development material (``dev.txt``,
    ``requirements-test.txt``) gives excluded components when the others
    name production ones, as dependency groups do. An include that cannot be
    read is named at the end of the run.
    """
    deps: list[Dependency] = []
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        logger.warning("Failed to read %s: %s", path, exc)
        return deps
    seen = _seen if _seen is not None else set()
    seen.add(_resolved_key(path))
    inside_of = root if root is not None else path.parent.resolve()
    dev_parts: list[tuple[str, Path, list[Dependency]]] = []
    own = 0                                  # requirements of this file itself

    for stripped, stated_hashes in requirement_lines_with_hashes(text):
        include = _REQ_INCLUDE.match(stripped)
        if include:
            name = include.group(1)
            target = path.parent / name
            if _VCS_OR_URL.match(name) or _resolved_key(target) in seen:
                continue                       # a URL is not read; each file once
            if not target.is_file() or not _readable(target, inside_of):
                _not_understood(target, f"-r in {path.name}: missing or outside the "
                                        f"scanned folder")
                continue
            found = scan_requirements_txt(target, target_envs=target_envs,
                                          root=inside_of, _seen=seen)
            if is_dev_requirements_file(target.name):
                dev_parts.append((target.name, target, found))
            else:
                deps.extend(found)
            continue
        url = ""
        if stripped.startswith(("-e ", "--editable ", "--editable=")):
            url = re.sub(r"^(?:-e|--editable)[ =]\s*", "", stripped)
        elif _VCS_OR_URL.match(stripped):
            url = stripped
        if url:
            # a VCS or archive URL names a component without a version we
            # could state; a local path is the project's own
            name = url_requirement_name(url) if _VCS_OR_URL.match(url) else ""
            if name:
                own += 1
                deps.append(Dependency(
                    name=name, version="", ecosystem="pypi",
                    purl=_make_purl("pypi", name, ""), source_kind="manifest",
                    declared_range=url.split(";", 1)[0].strip(),
                ))
            continue
        if stripped.startswith("-"):
            continue                                   # -r, -c, --index-url, …
        ohne_kommentar = stripped
        anforderung, _, marker_text = ohne_kommentar.partition(";")
        parts = pep508_parts(anforderung)
        if parts:
            name, version, declared = parts
            if not version and not pip_accepts(anforderung):
                # #301 (kunde2): "requests==" names no version, pip refuses
                # the line; the name stays, without a version, the line is said
                tree.note_requirement_incomplete(path, anforderung.strip())
                declared = ""
            dep = Dependency(
                name=name,
                version=version,
                ecosystem="pypi",
                purl=_make_purl("pypi", name, version),
                # only an exact pin is a version; ">=1.2" names a floor
                #: no version, the range
                # stays declared
                source_kind="" if version else "manifest",
                declared_range=declared,
            )
            _apply_markers(dep, [marker_text.strip()] if marker_text.strip() else [],
                           target_envs, path)
            if version:
                # pip names no files: one checksum is the package's, several per file
                python_dist_hashes(dep, [("", h) for h in stated_hashes])
            own += 1
            deps.append(dep)

    tree.note_requirements_file(path, own)
    for name, target, found in dev_parts:
        if deps:                     # unknown is not "dev": only beside production
            mark_dev_requirements(found, name)
            tree.note_requirements_dev(target)
        deps.extend(found)
    logger.info("Found %d dependencies in %s", len(deps), path)
    return deps


def mark_dev_requirements(deps: list[Dependency], file_name: str) -> None:
    """Mark what a requirements file named as development material gives."""
    for dep in deps:
        if dep.scope != "excluded":
            dep.scope = "excluded"
            dep.scope_reason = f"requirements file '{file_name}'"


_REQ_ENTRY = re.compile(r"requirements[-_.].+\.txt", re.IGNORECASE)


def requirement_entry_files(folder: Path) -> list[Path]:
    """The pip requirements files of *folder* besides ``requirements.txt``
    (#300, coordination 04.12.2026): ``requirements_all.txt``,
    ``requirements-dev.txt`` …, and every ``*.txt`` of a folder named
    ``requirements``."""
    out: list[Path] = []
    for entry in tree.entries(folder):
        name = entry.name
        if name == "requirements.txt" or not name.lower().endswith(".txt"):
            continue
        if (_REQ_ENTRY.fullmatch(name) or folder.name == "requirements") \
                and tree.is_file(entry):
            out.append(entry)
    return out


_REQ_CONSTRAINT = re.compile(r"^(?:-c|--constraint)(?:\s*=\s*|\s+)(\S+)$")


def _constraints_files(folder: Path, entries: list[Path]) -> set[Path]:
    """The requirements files of *folder* that are constraints files (#511):
    named so (``requirements-constraints.txt``, ``constraints-3.11.txt``),
    or named by a ``-c`` of a requirements file here and by no ``-r``.
    superset's plugin-chart-country-map/scripts/requirements-constraints.txt
    (a notebook's pins) put 8 packages into the bill."""
    named = {e for e in entries if re.search(r"(^|[-_.])constraints?($|[-_.])",
                                             e.name.rsplit(".", 1)[0].lower())}
    pinned: set[Path] = set()
    included: set[Path] = set()
    for f in [*entries, folder / "requirements.txt"]:
        if not tree.is_file(f):
            continue
        try:
            lines = requirement_lines(f.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        for line in lines:
            stripped = line.strip()
            for rx, into in ((_REQ_CONSTRAINT, pinned), (_REQ_INCLUDE, included)):
                m = rx.match(stripped)
                if m:
                    into.add((f.parent / m.group(1)).resolve())
    by_link = {e for e in entries if e.resolve() in pinned and e.resolve() not in included}
    return named | by_link


def is_dev_requirements_file(file_name: str) -> bool:
    """Whether a requirements file's name says development material:
    ``dev.txt``, ``requirements-test.txt``, ``requirements_docs.txt`` yes;
    ``base.txt``, ``requirements.txt``, ``requirements_all.txt`` no."""
    from jochwacht_sbom.sbom.dev_scope import is_dev_group

    stem = file_name.rsplit(".", 1)[0].lower()
    stem = re.sub(r"^requirements[-_.]?", "", stem)
    stem = re.sub(r"pre[-_.]?commit", "precommit", stem)   # requirements_test_pre_commit
    parts = [p for p in re.split(r"[-_.\s]+", stem) if p]
    return bool(parts) and (is_dev_group(stem) or all(
        p == "precommit" or is_dev_group(p) for p in parts))


def _resolved_key(path: Path) -> str:
    try:
        return str(path.resolve())
    except (OSError, RuntimeError):
        return str(path)


# Matches a PEP 508 requirement with a version constraint:
# "click>=8.1", "uvicorn[standard]==0.23", "pydantic >= 2.0, <3" …
_PYPROJECT_REQ_RE = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*[=~!<>]=*\s*([A-Za-z0-9._*-]+)"
)
#: A PEP 508 requirement split: name, extras, the version part (operators on).
_PEP508_PARTS_RE = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*([=~!<>@(].*)?$")
_PEP440_PIN = re.compile(r"===?\s*([A-Za-z0-9][A-Za-z0-9._+!-]*)")


def pep440_version_fields(spec: str) -> tuple[str, str]:
    """``(pinned version, declared range)`` of a PEP 440 version part. Only
    one exact pin is a version; a floor, a compatible release, an upper
    bound, an exclusion or several clauses name no installed version."""
    text = " ".join((spec or "").split()).strip("() ")
    if not text:
        return "", ""
    clauses = [c.strip() for c in text.split(",") if c.strip()]
    if len(clauses) == 1:
        m = _PEP440_PIN.fullmatch(clauses[0])
        if m and "*" not in m.group(1):
            return m.group(1), ""
    return "", text


def pip_accepts(requirement: str) -> bool:
    """Whether pip's own grammar (``packaging``) reads *requirement*, the
    marker cut: ``requests==`` and ``flask>=`` it refuses."""
    from packaging.requirements import InvalidRequirement, Requirement

    try:
        Requirement(requirement.strip())
    except InvalidRequirement:
        return False
    return True


def pep508_parts(requirement: str) -> tuple[str, str, str] | None:
    """``(name, pinned version, declared range)`` of a PEP 508 requirement
    (marker already cut), or None when it is no named requirement."""
    m = _PEP508_PARTS_RE.match(requirement.strip())
    if m is None:
        return None
    version, declared = pep440_version_fields(m.group(2) or "")
    return m.group(1), version, declared


def poetry_version_fields(spec: object) -> tuple[str, str]:
    """``(pinned version, declared range)`` of a Poetry specifier: a bare
    version and ``==x`` are exact; ``^8.1``, ``~1.2``, ``>=1,<2`` are not."""
    if isinstance(spec, dict):
        spec = spec.get("version", "")
    if not isinstance(spec, str):
        return "", ""
    text = spec.strip()
    if re.fullmatch(r"[0-9][A-Za-z0-9._+-]*", text):
        return text, ""
    return pep440_version_fields(text)


def _poetry_spec_version(spec: object) -> str:
    """Extract a concrete version from a Poetry dependency specifier.

    Handles plain strings (``"^8.1"``, ``">=1.0,<2"``) and tables with a
    ``version`` key. Git / path / URL specifiers yield ``""``.
    """
    if isinstance(spec, dict):
        spec = spec.get("version", "")
    if not isinstance(spec, str):
        return ""
    match = re.match(r"[\^~=<>!\s]*([0-9][A-Za-z0-9._*-]*)", spec)
    return match.group(1) if match else ""


def scan_pyproject_toml(path: Path) -> list[Dependency]:
    """Parse a pyproject.toml (PEP 621, PEP 735 dependency-groups, Poetry).

    Skipped entirely when a ``poetry.lock`` or ``uv.lock`` sits next to it —
    those lockfiles carry the fully resolved closure for the same dependency
    set and win. Requirement entries without any version constraint are
    skipped (no concrete version to put into an SBOM).
    """
    deps: list[Dependency] = []
    from jochwacht_sbom.sbom.dev_scope import usable_lock

    for lockfile in ("poetry.lock", "uv.lock"):
        # Only a USABLE lockfile stands in for pyproject.toml; an unusable
        # one is skipped by its reader, and then this file counts.
        if path.with_name(lockfile).is_file() and usable_lock(path.with_name(lockfile)):
            logger.info("Skipping %s — %s present", path, lockfile)
            return deps

    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, OSError) as exc:
        _not_understood(path, exc)
        return deps

    from jochwacht_sbom.sbom.dev_scope import (
        poetry_dependency_tables,
        pyproject_requirements,
        strongest_per_name,
    )

    def _add(name: str, version: str, scope: str, reason: str, declared: str = "") -> None:
        if name:
            deps.append(Dependency(
                name=name,
                version=version,
                ecosystem="pypi",
                purl=_make_purl("pypi", name, version),
                # an exact pin is a version; a floor or range is none — the
                # version is unknown, the range stays declared.
                source_kind="" if version else "manifest",
                declared_range=declared,
                # Runtime required, extras optional, development groups
                # excluded with their name (shared rule, sbom/dev_scope.py).
                scope=scope,
                scope_reason=reason,
            ))

    project = data.get("project")
    own = project.get("name") if isinstance(project, dict) else None
    own_key = re.sub(r"[-_.]+", "-", own).lower() if isinstance(own, str) else ""
    for req, scope, reason in pyproject_requirements(data):
        parts = pep508_parts(req.split(";", 1)[0])
        # the project naming itself in its own groups is no component
        if parts and re.sub(r"[-_.]+", "-", parts[0]).lower() != own_key:
            _add(parts[0], parts[1], scope, reason, parts[2])

    for table, scope, reason in poetry_dependency_tables(data):
        for name, spec in table.items():
            if name == "python":
                continue
            version, declared = poetry_version_fields(spec)
            _add(name, version, scope, reason, declared)
    deps[:] = strongest_per_name(deps)

    logger.info("Found %d dependencies in %s", len(deps), path)
    return deps


def scan_poetry_lock(
    path: Path, *, target_envs: list[TargetEnv] | None = None,
) -> list[Dependency]:
    """Parse a Poetry poetry.lock (TOML) file."""
    deps: list[Dependency] = []
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, OSError) as exc:
        _not_understood(path, exc)
        return deps

    # Poetry < 1.5 lists the files under [metadata.files], by package name.
    legacy = (data.get("metadata") or {}).get("files") or {}
    # #506: the extras that name a package (textual: syntax → tree-sitter …)
    extras_of: dict[str, list[str]] = {}
    raw_extras = data.get("extras")
    for extra, members in (raw_extras.items() if isinstance(raw_extras, dict) else []):
        for member in members if isinstance(members, list) else []:
            if isinstance(member, str):
                key = _normalise_package_name(re.split(r"[\s(\[<>=!~;]", member, maxsplit=1)[0])
                extras_of.setdefault(key, []).append(str(extra))
    for pkg in data.get("package", []):
        name = pkg.get("name", "")
        version = pkg.get("version", "")
        if name and version:
            dep = Dependency(
                name=name,
                version=version,
                ecosystem="pypi",
                purl=_make_purl("pypi", name, version),
                description=pkg.get("description"),
            )
            # #506: Poetry 2 names the groups of a package, Poetry < 1.5 its
            # category; without the group "main" it is for development
            # (poetry: 24 of 77 only in typing, test, dev …)
            groups = pkg.get("groups")
            if not isinstance(groups, list):
                category = pkg.get("category")
                groups = [category] if isinstance(category, str) else []
            groups = [g for g in groups if isinstance(g, str)]
            if groups and "main" not in groups:
                dep.scope = "excluded"
                dep.scope_reason = (f"poetry.lock group {', '.join(groups)}: "
                                    "development only, not shipped")
            elif pkg.get("optional") is True:
                # #506: installed only with an extra of the project
                named = extras_of.get(_normalise_package_name(name), [])
                dep.scope = "optional"
                dep.condition = ("poetry.lock: extra " + ", ".join(sorted(named))
                                 if named else "poetry.lock: optional = true (an extra)")
            # Poetry writes ONE marker string per package ("markers = …").
            _apply_markers(dep, [str(pkg.get("markers") or "")], target_envs, path)
            files = pkg.get("files")
            if not isinstance(files, list) and isinstance(legacy, dict):
                files = legacy.get(name)
            python_dist_hashes(dep, [(_file_name(f), f.get("hash"))
                                     for f in files or [] if isinstance(f, dict)])
            deps.append(dep)

    logger.info("Found %d dependencies in %s", len(deps), path)
    return deps


def requirement_lines(text: str) -> list[str]:
    """The logical lines of a requirements file, pip's options cut off
    (see :func:`requirement_lines_with_hashes`)."""
    return [line for line, _ in requirement_lines_with_hashes(text)]


def requirement_lines_with_hashes(text: str) -> list[tuple[str, list[str]]]:
    """The logical lines of a requirements file: a line ending in ``\\``
    continues on the next (pip-compile --generate-hashes writes every pin
    so), comments cut, pip's per-requirement options (``--hash``,
    ``--config-settings``, ``--global-option`` …) cut off:
    "requests==2.31.0 \\" with hash lines lost its version."""
    logical: list[str] = []
    buf = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        # pip's join_lines: a line that IS a comment (COMMENT_RE.match,
        # "#" at its start or after leading whitespace) ends a continuation,
        # even when it ends in "\\" (measured with pip 25.0.1:
        # "six==1.16.0 \\" / "# note \\" / "attrs==23.2.0" gives both). A
        # comment AFTER a pin ("requests==2.31.0 # note \\") does continue, as
        # in pip: the next line goes into the comment.
        if re.match(r"(^|\s+)#", line):
            logical.append(buf + " " + line if buf else line)
            buf = ""
            continue
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        logical.append(buf + line)
        buf = ""
    if buf:
        logical.append(buf)
    out: list[tuple[str, list[str]]] = []
    for line in logical:
        line = _strip_requirement_comment(line.strip())
        if not line:
            continue
        hashes: list[str] = []
        if not line.startswith("-"):
            # pip-compile --generate-hashes: one --hash per file (0.22.0-a)
            hashes = re.findall(r"\s--hash[= ]\s*(\S+)", line)
            m = re.search(r"\s--?[A-Za-z]", line)
            if m:
                line = line[: m.start()].strip()
        if line:
            out.append((line, hashes))
    return out


_VCS_OR_URL = re.compile(r"^(?:git|hg|svn|bzr)\+|^[A-Za-z][A-Za-z0-9+.-]*://")
_ARCHIVE_NAME = re.compile(
    r"([A-Za-z0-9][A-Za-z0-9._]*?)-[0-9][^/]*?(?:\.whl|\.tar\.gz|\.zip|\.tar\.bz2)$")


def url_requirement_name(url: str) -> str:
    """The project name of a URL requirement: ``#egg=name`` first, else the
    archive's file name (``pkg-1.0-py3-none-any.whl``), else ``""``."""
    m = re.search(r"[#&]egg=([A-Za-z0-9][A-Za-z0-9._-]*)", url)
    if m:
        return m.group(1)
    tail = url.split("#", 1)[0].split("?", 1)[0].rstrip("/").rsplit("/", 1)[-1]
    m = _ARCHIVE_NAME.fullmatch(tail)
    return m.group(1) if m else ""


def _strip_requirement_comment(line: str) -> str:
    """A requirements line without its trailing ``#`` comment.

    pip starts a comment at a ``#`` that begins the line or follows
    whitespace; a ``#`` glued to text is part of the value.
    """
    if line.startswith("#"):
        return ""
    treffer = re.search(r"\s#", line)
    return line[: treffer.start()].strip() if treffer else line.strip()


def _normalise_package_name(name: str) -> str:
    """PEP 503: ``Foo_Bar`` and ``foo.bar`` are the same project as ``foo-bar``.

    ``.lower()`` alone made them three different nodes in the graph. uv
    normalises, so all 15 lockfiles on this machine are unaffected — but an
    unnormalised name produced a real false exclusion in a constructed case
    (found in review), and that is the one error class this function must
    never commit.
    """
    return re.sub(r"[-_.]+", "-", name).lower()


def _mark_unreachable_under_markers(
    deps: list[Dependency],
    marked_edges: dict[str, list[tuple[str, str]]],
    roots: set[str],
    target_envs: list[TargetEnv],
) -> None:
    """Mark packages that only a false edge condition leads to.

    uv writes a condition in two places: on the package entry
    (``resolution-markers``, handled per entry) and on a dependency EDGE
    (``dependencies = [{ name = "colorama", marker = "sys_platform ==
    'win32'" }]``). Reading only the first missed the second kind — on the
    measured lockfile (python=3.10, linux, x86_64) THREE packages reach the
    bill solely through an edge no target environment satisfies: colorama
    (win32), setuptools (>= 3.12) and opencv-python (uv's ``sys_platform ==
    '_'`` idiom for "never", written by an ``override-dependencies`` entry).
    An earlier count of five named joblib and threadpoolctl too; measured,
    their edge is ``python_full_version < '3.11'``, which is TRUE for 3.10 —
    they ship.

    The difference of TWO traversals, not one. Reachability alone would also
    catch every development dependency — mypy, ruff, playwright are
    unreachable from the production roots for an entirely different reason,
    and calling those "not shipped into your target environment" would be a
    false statement about the customer's project (measured: 11 unreachable
    without markers, 14 with — the difference of 3 is the marker effect).
    So: reachable when markers are
    ignored, NOT reachable when they are honoured. Only that difference is a
    marker exclusion. This reader has no dev-scope closure at all (a
    deliberate simplification of the twin), and the two-traversal rule is
    exactly what makes that safe: development material is unreachable in
    BOTH traversals, so it never appears in the difference.

    In doubt, shipped: an undecidable edge marker counts as satisfiable.
    """
    def erreichbar(*, beachte_marker: bool) -> set[str]:
        gesehen: set[str] = set()
        rand = list(roots)
        while rand:
            knoten = rand.pop()
            if knoten in gesehen:
                continue
            gesehen.add(knoten)
            for kind, marker in marked_edges.get(knoten, []):
                if kind in gesehen:
                    continue
                erfuellbar = (
                    not beachte_marker
                    or not marker
                    or markers_mod.evaluate([marker], target_envs).shipped
                )
                if erfuellbar:
                    rand.append(kind)
        return gesehen

    mit = erreichbar(beachte_marker=True)
    nur_marker = erreichbar(beachte_marker=False) - mit
    if not nur_marker:
        return
    ziele = "; ".join(e.label for e in target_envs)
    for dep in deps:
        schluessel = _normalise_package_name(dep.name)
        if schluessel not in nur_marker or dep.scope:
            continue
        # Only the packages a FALSE edge points at may be told so. One that
        # falls out because its parent does not ship gets the true reason
        # instead — the first version said "only reached through a condition
        # that is false" and printed a marker that was TRUE beside it
        # (found in review). In a liability document a wrong reason is worse
        # than no reason.
        bedingungen = sorted({
            m for eltern, kanten in marked_edges.items()
            for kind, m in kanten
            if kind == schluessel and m and eltern in mit
        })
        if bedingungen:
            dep.scope_reason = (
                f"only reached through a dependency condition that is false "
                f"for every target environment ({ziele})"
            )
            # Never overwrite the entry's OWN resolution-markers: they are
            # what the lockfile wrote at this entry, and replacing them with
            # an edge condition loses the trace back to the file.
            if not dep.markers:
                dep.markers = tuple(bedingungen)
        else:
            dep.scope_reason = (
                f"every package that depends on it is itself not shipped into "
                f"any target environment ({ziele})"
            )
        dep.scope = "excluded"
        # A component cannot be "counted as shipped" and excluded at once.
        dep.marker_note = ""
        logger.info("%s %s not shipped: %s", dep.name, dep.version, dep.scope_reason)


def _apply_markers(
    dep: Dependency, roh: list[str], target_envs: list[TargetEnv] | None, path: Path,
) -> None:
    """Record what the markers of one entry mean for *dep*.

    Nothing happens without declared target environments — the output then
    stays bit-identical to the release before this feature.
    """
    roh = [m for m in roh if m.strip()]
    if not roh or not target_envs:
        return
    dep.markers = tuple(roh)
    urteil = markers_mod.evaluate(roh, target_envs)
    if urteil.undecidable:
        logger.warning("%s %s (%s): %s", dep.name, dep.version, path.name, urteil.reason)
        dep.marker_note = urteil.reason
    elif not urteil.shipped:
        dep.scope = "excluded"
        dep.scope_reason = urteil.reason
        logger.info("%s %s not shipped: %s", dep.name, dep.version, urteil.reason)


def scan_uv_lock(
    path: Path, *, target_envs: list[TargetEnv] | None = None,
) -> list[Dependency]:
    """Parse a uv uv.lock (TOML) file.

    The lockfile carries the fully resolved transitive closure of a uv
    project or workspace. Workspace members themselves (``source`` is
    ``editable``/``virtual``/``directory``) are the scanned project's own
    code, not third-party dependencies, and are skipped.
    """
    deps: list[Dependency] = []
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, OSError) as exc:
        _not_understood(path, exc)
        return deps

    # The same scope rule as the suite (sbom/dev_scope.py, block 5): what
    # the members' dependencies reach is required, what only their extras
    # reach optional, what only dev groups reach excluded.
    edges: dict[str, set[str]] = {}
    marked_edges: dict[str, list[tuple[str, str]]] = {}
    roots: set[str] = set()
    main_roots: set[str] = set()
    extra_roots: set[str] = set()
    members = 0

    packages = data.get("package", [])
    if not isinstance(packages, list):
        # Unexpected form: skipped and named, the run goes on.
        logger.warning("Skipped %s: 'package' is not a list", path)
        return deps
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name", "")
        version = pkg.get("version", "")
        if not isinstance(name, str) or not isinstance(version, str):
            continue        # "name = 5": skipped, not a TypeError
        source = pkg.get("source", {})
        kanten: list[tuple[str, str]] = []
        main_children: set[str] = set()
        extras = pkg.get("optional-dependencies") or {}
        for nr, gruppe in enumerate([pkg.get("dependencies") or []] + list(
            extras.values() if isinstance(extras, dict) else []
        )):
            for rel in gruppe or []:
                if isinstance(rel, dict) and rel.get("name"):
                    kind = _normalise_package_name(str(rel["name"]))
                    kanten.append((kind, str(rel.get("marker") or "")))
                    if nr == 0:
                        main_children.add(kind)
        children = {k for k, _ in kanten}
        if name:
            marked_edges.setdefault(_normalise_package_name(name), []).extend(kanten)
            edges.setdefault(_normalise_package_name(name), set()).update(children)
        if isinstance(source, dict) and (
            "editable" in source or "virtual" in source or "directory" in source
        ):
            members += 1
            roots.update(children)
            main_roots.update(main_children)
            extra_roots.update(children - main_children)
            continue
        if name and version:
            dep = Dependency(
                name=name,
                version=version,
                ecosystem="pypi",
                purl=_make_purl("pypi", name, version),
            )
            # One package entry per RESOLUTION: uv writes the same package
            # several times, each with the markers that select it.
            roh = [str(m) for m in (pkg.get("resolution-markers") or []) if str(m).strip()]
            _apply_markers(dep, roh, target_envs, path)
            files = [pkg.get("sdist")] + list(pkg.get("wheels") or [])
            python_dist_hashes(dep, [(_file_name(f), f.get("hash"))
                                     for f in files if isinstance(f, dict)])
            deps.append(dep)

    if members and roots:
        from jochwacht_sbom.sbom.dev_scope import closure_scope

        closure_scope(deps, edges, main_roots, extra_roots, key=_normalise_package_name)
    if target_envs and members and roots:
        _mark_unreachable_under_markers(deps, marked_edges, roots, target_envs)

    logger.info("Found %d dependencies in %s", len(deps), path)
    return deps


def scan_pipfile_lock(path: Path) -> list[Dependency]:
    """Parse a Pipenv Pipfile.lock (JSON) file."""
    deps: list[Dependency] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        _not_understood(path, exc)
        return deps

    if not isinstance(data, dict):
        # A JSON file whose top level is not an object is not this manifest:
        # measured on grpc (16.09.2026), examples/node/package.json holds a
        # STRING ("these examples have moved"). json.loads succeeds, and the
        # reader then crashed with AttributeError on data.get. Say it in the
        # same words as a parse failure, so it is visible, and carry on.
        _not_understood(path, f"top level is {type(data).__name__}, not an object")
        return deps

    # #507: "develop" is what `pipenv install --dev` adds; what stands in
    # "default" too ships (pipenv: 77 of 85 only in develop were required)
    shipped: set[str] = set()
    for section in ("default", "develop"):
        entries = data.get(section)
        for name, info in (entries.items() if isinstance(entries, dict) else []):
            if not isinstance(info, dict):
                continue
            version = str(info.get("version", "")).lstrip("=")
            key = _normalise_package_name(name)
            if section == "default":
                shipped.add(key)
            elif key in shipped:
                continue
            if name and version:
                dep = Dependency(
                    name=name,
                    version=version,
                    ecosystem="pypi",
                    purl=_make_purl("pypi", name, version),
                )
                if section == "develop":
                    dep.scope = "excluded"
                    dep.scope_reason = "Pipfile.lock develop: development only, not shipped"
                # Pipfile.lock names no files: one checksum is the package's,
                # several are per file.
                hashes = info.get("hashes")
                python_dist_hashes(dep, [("", h) for h in hashes or []]
                                   if isinstance(hashes, list) else [])
                deps.append(dep)

    logger.info("Found %d dependencies in %s", len(deps), path)
    return deps


#: The version fields of a vcpkg override (one of them is set).
_VCPKG_VERSION_KEYS = ("version", "version-semver", "version-date", "version-string")


#: vcpkg features that build the tests (#497): their dependencies ship nothing
_VCPKG_TEST_FEATURES = frozenset({"test", "tests"})


def scan_vcpkg_json(path: Path) -> list[Dependency]:
    """Parse a vcpkg.json manifest."""
    deps: list[Dependency] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        _not_understood(path, exc)
        return deps

    if not isinstance(data, dict):
        # A JSON file whose top level is not an object is not this manifest:
        # measured on grpc (16.09.2026), examples/node/package.json holds a
        # STRING ("these examples have moved"). json.loads succeeds, and the
        # reader then crashed with AttributeError on data.get. Say it in the
        # same words as a parse failure, so it is visible, and carry on.
        _not_understood(path, f"top level is {type(data).__name__}, not an object")
        return deps

    # "overrides" pin a version for the whole graph and win over "version>="
    # (vcpkg's versioning rules); the port version is the port's own revision,
    # never part of the upstream version (#355: "1.0.1f#3" matched nothing).
    overrides: dict[str, tuple[str, str]] = {}
    raw_overrides = data.get("overrides", [])
    for entry in raw_overrides if isinstance(raw_overrides, list) else []:
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
            continue
        version = next((str(entry[k]) for k in _VCPKG_VERSION_KEYS
                        if isinstance(entry.get(k), (str, int))), "")
        port = entry.get("port-version")
        if version:
            overrides[entry["name"]] = (version, str(port) if isinstance(port, int) else "")

    def component(name: str, minimum: str) -> Dependency:
        if name in overrides:
            version, port = overrides[name]
            return Dependency(
                name=name, version=version, ecosystem="vcpkg",
                purl=_make_purl("vcpkg", name, version),
                properties={"vcpkg-port-version": port} if port else {})
        # "version>=" is a floor, not the version that is built: the baseline
        # decides that, and without vcpkg's install it is unknown.
        return Dependency(name=name, version="", ecosystem="vcpkg",
                          purl=f"pkg:vcpkg/{name}",
                          declared_range=f">={minimum}" if minimum else "")

    def entries(raw: object) -> list[tuple[str, str]]:
        out = []
        for entry in raw if isinstance(raw, list) else []:
            if isinstance(entry, str):
                out.append((entry, ""))
            elif isinstance(entry, dict) and isinstance(entry.get("name"), str):
                out.append((entry["name"], str(entry.get("version>=", "") or "")))
        return out

    listed: set[str] = set()
    for name, minimum in entries(data.get("dependencies", [])):
        if name and name not in listed:
            listed.add(name)
            deps.append(component(name, minimum))
    # #497: the dependencies of a feature (vowpal_wabbit "tests": gtest,
    # "lda": boost-math) were not read. A feature on by default
    # (default-features) is built: its dependencies are required. Any other
    # is built only when asked for: optional, with the feature as the
    # condition. A direct dependency wins; a feature naming the port itself
    # (to switch on another of its features) is no dependency.
    own = data.get("name")
    raw_default = data.get("default-features", [])
    default = {f if isinstance(f, str) else f.get("name") for f in
               (raw_default if isinstance(raw_default, list) else [])
               if isinstance(f, (str, dict))}
    raw_features = data.get("features", {})
    features = raw_features if isinstance(raw_features, dict) else {}
    for feature in sorted(features, key=lambda f: (f not in default, f)):
        body = features[feature]
        for name, minimum in entries(body.get("dependencies") if isinstance(body, dict) else []):
            if not name or name in listed or name == own:
                continue
            listed.add(name)
            dep = component(name, minimum)
            dep.properties["vcpkg-feature"] = feature
            if feature.lower() in _VCPKG_TEST_FEATURES:
                # #497: a feature for the tests ships nothing
                dep.scope = "excluded"
                dep.scope_reason = (f"vcpkg.json feature {feature}: "
                                    "needed for tests only, not shipped")
            elif feature not in default:
                dep.scope = "optional"
                dep.condition = f"vcpkg.json: feature {feature}"
            deps.append(dep)
    # An override of a port that is no direct dependency pins it wherever the
    # graph pulls it in; whether it does is not proven without vcpkg itself.
    for name in sorted(set(overrides) - listed):
        dep = component(name, "")
        dep.scope = "optional"
        dep.properties["vcpkg-pinned-by"] = "overrides (not a direct dependency)"
        deps.append(dep)

    logger.info("Found %d dependencies in %s", len(deps), path)
    return deps


def _fetches(content: str) -> list[Dependency]:
    """FetchContent_Declare/_Populate and ExternalProject_Add that download
    (shared reader, #474) as components."""
    from jochwacht_sbom.analyzer.parsers.cmake import fetch_content_declarations

    return [Dependency(
        name=decl.name,
        version=decl.version,
        ecosystem="cmake",
        purl=_make_purl("cmake", decl.name, decl.version),
        declared_range=decl.declared_range,
    ) for decl in fetch_content_declarations(content)]


#: #541 (coordination 05.12.2026): a module's function may serve tests
#: only (vowpal_wabbit fetches googletest in cmake/VowpalWabbitUtils.cmake);
#: which calls it is not read. No name list decides.
CMAKE_MODULE_FETCH_REASON = "fetched in a CMake module; test-only use not determined"


def scan_cmake_fetches(path: Path) -> list[Dependency]:
    """The fetches of a ``*.cmake`` module (#474): optional, with the reason
    that its use is not determined (#541)."""
    try:
        deps = _fetches(path.read_text(encoding="utf-8"))
    except OSError as exc:
        logger.warning("Failed to read %s: %s", path, exc)
        return []
    for dep in deps:
        dep.scope = "optional"
        dep.properties["not-resolved-reason"] = CMAKE_MODULE_FETCH_REASON
    return deps


def scan_cmake(
    path: Path, *, cmake_ctx: CMakeContext | None = None,
) -> list[Dependency]:
    """Best-effort scan of CMakeLists.txt for FetchContent and find_package.

    ``find_package`` is classified branch-, option- and cache-aware:
    a call behind an off-by-default ``option()`` is an ALTERNATIVE — it carries
    its guard in :attr:`Dependency.condition` and is never reported as present.
    A ``CMakeCache.txt`` in the tree decides the build: branches not taken are
    dropped. *cmake_ctx* is the project-wide option/cache context; when omitted
    it is built from *path*'s directory (covers a standalone single-file scan).
    """
    deps: list[Dependency] = []
    try:
        content = path.read_text(encoding="utf-8")
    except OSError as exc:
        logger.warning("Failed to read %s: %s", path, exc)
        return deps

    # Each declaration read up to its own ")" (shared reader, as in the
    # suite): version from GIT_TAG or the URL archive; a branch is none.
    deps.extend(_fetches(content))

    ctx = cmake_ctx if cmake_ctx is not None else build_cmake_context(path.parent)
    from jochwacht_sbom.sbom.classify import is_build_tool

    for hit in find_packages(content, ctx):
        if hit.state == "absent":
            continue  # the cache decides this branch is not built
        # find_package(X 1.2) declares a MINIMUM, not the linked version
        # (#475: eclipse-paho-mqtt-c 1.3.14 stood as the version): it is the
        # declared range ">=1.2", the version stays unresolved unless a
        # configured build's cache names it.
        version = ""
        declared = f">={hit.version}" if hit.version else ""
        source_kind = "manifest"
        scope = ""
        condition = ""
        # Tooling is never a decision for the customer: a known
        # build tool (Git) or a project Find module that only locates a
        # PROGRAM (OpenSSLbins) travels marked excluded — listed, never asked.
        if hit.name in ctx.program_modules or is_build_tool(hit.name):
            scope = "excluded"
        if hit.state == "conditional":
            # An alternative behind an off-by-default option — surfaced with
            # its guard, never confirmed; optional in the generated SBOM.
            condition = hit.condition
            scope = "optional"
        elif ctx.has_cache:
            # The build is CONFIGURED — the branch was decided by the cache, so
            # this is a build-provenance component even when the cache carries
            # no version for it (Befund 41/45: lifecycle hangs on the cache
            # FILE, not on a variable hit — libwebsockets detects TLS in its own
            # lib/tls/CMakeLists.txt, so the cache has no OPENSSL_VERSION).
            source_kind = ""
            cache_ver = version_from_cache(hit.name, ctx)
            if cache_ver:
                version, declared = cache_ver, ""
        deps.append(Dependency(
            name=hit.name,
            version=version,
            ecosystem="cmake",
            purl=_make_purl("cmake", hit.name, version),
            source_kind=source_kind,
            condition=condition,
            scope=scope,
            declared_range=declared,
        ))

    logger.info("Found %d dependencies in %s", len(deps), path)
    return deps


def scan_gitmodules(path: Path) -> list[Dependency]:
    """Git submodules — :mod:`jochwacht_sbom.sbom.submodules` (#471)."""
    from jochwacht_sbom.sbom.submodules import scan_gitmodules as read

    return read(path)  # type: ignore[return-value]


def scan_west_manifest(path: Path, root: Path | None = None) -> list[Dependency]:
    """Parse a Zephyr ``west.yml`` — shared code in :mod:`jochwacht_sbom.sbom.west`.
    Its imports are followed inside *root*, the scanned folder (#472)."""
    from jochwacht_sbom.sbom.west import read_west_manifest

    return read_west_manifest(path, root)


def scan_jochwacht_deps(path: Path) -> list[Dependency]:
    """Parse a jochwacht-deps.yaml manual dependency declaration."""
    deps: list[Dependency] = []
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (yaml.YAMLError, OSError) as exc:
        _not_understood(path, exc)
        return deps

    if not isinstance(data, dict):
        return deps

    for entry in data.get("dependencies", []):
        if not isinstance(entry, dict):
            continue
        name = entry.get("name", "")
        version = entry.get("version", "")
        if name and version:
            # Optional per-entry ecosystem (e.g. written by jochwacht_sbom.check.convert);
            # defaults to "manual" so existing declarations behave unchanged.
            ecosystem = str(entry.get("ecosystem") or "manual")
            # A declared purl/cpe wins over anything synthesized — the Zynq
            # demo declared 57 purls and 3 CPEs that this parser silently
            # dropped.
            deps.append(Dependency(
                name=name,
                version=str(version),
                ecosystem=ecosystem,
                license=entry.get("license"),
                supplier=entry.get("supplier"),
                description=entry.get("description"),
                purl=str(entry.get("purl") or "") or _make_purl(ecosystem, name, str(version)),
                cpe=entry.get("cpe"),
                scope=str(entry.get("scope") or ""),
                declared=True,
            ))

    logger.info("Found %d dependencies in %s", len(deps), path)
    return deps


def scan_cargo_lock(path: Path) -> list[Dependency]:
    """Parse a Rust Cargo.lock (TOML) file."""
    deps: list[Dependency] = []
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, OSError) as exc:
        _not_understood(path, exc)
        return deps

    for pkg in data.get("package", []):
        name = pkg.get("name", "")
        version = pkg.get("version", "")
        # Skip local workspace crates (no source field)
        if name and version and "source" in pkg:
            # #417: "checksum" is the SHA-256 of the .crate file crates.io
            # serves; a git source states none, and none is made up
            checksum = pkg.get("checksum")
            deps.append(Dependency(
                name=name,
                version=version,
                ecosystem="cargo",
                purl=_make_purl("cargo", name, version),
                hashes=({"SHA-256": checksum.lower()} if isinstance(checksum, str)
                        and re.fullmatch(r"[0-9a-fA-F]{64}", checksum) else {}),
            ))

    logger.info("Found %d dependencies in %s", len(deps), path)
    return deps


#: What composer.json requires that is the platform, not a package.
_COMPOSER_PLATFORM = re.compile(
    r"^(php(-64bit|-ipv6|-zts|-debug)?|hhvm|ext-.+|lib-.+|composer(-plugin-api|-runtime-api)?)$")
#: The note of a composer.json read without composer.lock (#372).
COMPOSER_UNRESOLVED = "composer.json requirement; composer.lock missing"
COMPOSER_LOCK_MISSING = ("composer.lock missing: the PHP part of the bill holds the "
                         "requirements of composer.json without versions. Commit "
                         "composer.lock (composer install writes it) and scan again.")


def _composer_version(raw: object) -> str:
    """Composer writes "v1.2.3" for a tag named so; the purl takes 1.2.3."""
    v = str(raw or "").strip()
    return v[1:] if re.match(r"^v\d", v) else v


def scan_composer_lock(path: Path) -> list[Dependency]:
    """PHP: composer.lock (#372). ``packages`` ship, ``packages-dev`` are
    excluded; ``pkg:composer/<vendor>/<name>@<version>``; licence and
    ``dist.shasum`` (SHA-1) as the lockfile states them."""
    deps: list[Dependency] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        _not_understood(path, exc)
        return deps
    if not isinstance(data, dict):
        _not_understood(path, f"top level is {type(data).__name__}, not an object")
        return deps
    for section, scope in (("packages", "required"), ("packages-dev", "excluded")):
        entries = data.get(section)
        for pkg in entries if isinstance(entries, list) else []:
            if not isinstance(pkg, dict) or not isinstance(pkg.get("name"), str):
                continue
            name = pkg["name"].strip().lower()
            version = _composer_version(pkg.get("version"))
            if not name or not version:
                continue
            licence = pkg.get("license")
            names = [x for x in licence if isinstance(x, str)] if isinstance(licence, list) \
                else ([licence] if isinstance(licence, str) else [])
            dist = pkg.get("dist")
            shasum = dist.get("shasum") if isinstance(dist, dict) else None
            deps.append(Dependency(
                name=name, version=version, ecosystem="composer",
                purl=_make_purl("composer", name, version), scope=scope,
                license=(" OR ".join(names) if len(names) > 1 else
                         (names[0] if names else None)),
                license_origin=path.name,
                hashes=({"SHA-1": shasum.lower()} if isinstance(shasum, str)
                        and re.fullmatch(r"[0-9a-fA-F]{40}", shasum) else {}),
            ))
    logger.info("Found %d dependencies in %s", len(deps), path)
    return deps


def scan_composer_json_orphan(path: Path) -> list[Dependency]:
    """composer.json without composer.lock beside it: the requirements,
    without versions, marked not resolved (with a lock, the lock is read)."""
    if (path.parent / "composer.lock").is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        _not_understood(path, exc)
        return []
    if not isinstance(data, dict):
        return []
    deps: list[Dependency] = []
    for section, scope in (("require", ""), ("require-dev", "excluded")):
        reqs = data.get(section)
        for name, constraint in (reqs.items() if isinstance(reqs, dict) else []):
            if not isinstance(name, str) or _COMPOSER_PLATFORM.match(name.lower()):
                continue
            dep = Dependency(name=name.lower(), version="", ecosystem="composer",
                             purl=f"pkg:composer/{name.lower()}", scope=scope,
                             declared_range=str(constraint) if constraint else "")
            dep.versions_unresolved = True
            dep.properties["version-unresolved"] = COMPOSER_UNRESOLVED
            deps.append(dep)
    return deps


#: npm/SRI algorithm → CycloneDX hash algorithm.
_SRI_ALG = {"sha1": "SHA-1", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}


def sri_hashes(integrity: object) -> dict[str, str]:
    """An npm ``integrity`` (Subresource Integrity, ``sha512-<base64>``, one
    or more separated by blanks) as CycloneDX hashes, algorithm → hex."""
    out: dict[str, str] = {}
    if not isinstance(integrity, str):
        return out
    for part in integrity.split():
        alg, _, b64 = part.partition("-")
        cdx = _SRI_ALG.get(alg.lower())
        if not cdx or not b64:
            continue
        try:
            out[cdx] = base64.b64decode(b64, validate=True).hex()
        except (binascii.Error, ValueError):
            continue
    return out


#: Python lockfile algorithm prefix ("sha256:…") → CycloneDX algorithm.
_PY_HASH_ALG = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256",
                "sha384": "SHA-384", "sha512": "SHA-512"}


def _py_hash(value: object) -> dict[str, str]:
    """``"sha256:<hex>"`` as CycloneDX algorithm → hex; anything else empty."""
    if not isinstance(value, str):
        return {}
    alg, _, hexa = value.strip().partition(":")
    cdx = _PY_HASH_ALG.get(alg.lower())
    if not cdx or not re.fullmatch(r"[0-9a-fA-F]{32,128}", hexa):
        return {}
    return {cdx: hexa.lower()}


def python_dist_hashes(dep: Dependency, files: list[tuple[str, object]]) -> None:
    """The checksum a Python lockfile states for the package (0.22.0-a).

    A package has several files (an sdist, wheels per platform), each with
    its own checksum. The bill takes the sdist's; without one, the only
    wheel's; the file is the property jochwacht:hash-file. Several wheels
    and no sdist: no single checksum, counted in ``file_hashes``. *files*
    are (file name, "alg:hex"); the name may be empty (Pipfile.lock)."""
    stated = [(name, h) for name, raw in files if (h := _py_hash(raw))]
    if not stated:
        return
    sdists = [s for s in stated if s[0] and not s[0].endswith(".whl")]
    chosen = sdists[0] if len(sdists) == 1 else (stated[0] if len(stated) == 1 else None)
    if chosen is None:
        dep.file_hashes = len(stated)
        dep.file_hashes_unnamed = not any(name for name, _ in stated)
        return
    dep.hashes = dict(chosen[1])
    if chosen[0]:
        dep.properties["hash-file"] = chosen[0]


def _file_name(entry: dict[str, object]) -> str:
    for key in ("filename", "file", "url", "path"):
        value = entry.get(key)
        if isinstance(value, str) and value:
            return value.rsplit("/", 1)[-1].split("#", 1)[0]
    return ""


def npm_license(value: object) -> str:
    """The ``license`` of a lockfile entry: an SPDX expression as written;
    the old forms ``{"type": "MIT"}`` and a list of them joined with OR."""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, dict) and isinstance(value.get("type"), str):
        return value["type"].strip()
    if isinstance(value, list):
        names = [npm_license(v) for v in value]
        names = [n for n in names if n]
        return " OR ".join(names) if len(names) > 1 else (names[0] if names else "")
    return ""


def scan_package_lock_json(path: Path) -> list[Dependency]:
    """Parse an npm package-lock.json (v1/v2/v3) file."""
    deps: list[Dependency] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        _not_understood(path, exc)
        return deps

    if not isinstance(data, dict):
        # A JSON file whose top level is not an object is not this manifest:
        # measured on grpc (16.09.2026), examples/node/package.json holds a
        # STRING ("these examples have moved"). json.loads succeeds, and the
        # reader then crashed with AttributeError on data.get. Say it in the
        # same words as a parse failure, so it is visible, and carry on.
        _not_understood(path, f"top level is {type(data).__name__}, not an object")
        return deps

    # v2/v3 format: "packages" dict with node_modules paths
    packages = data.get("packages", {})
    if packages:
        for pkg_path, info in packages.items():
            if not pkg_path:  # Skip root entry ""
                continue
            # Skip workspace links (local packages, not external deps)
            if info.get("link"):
                continue
            version = info.get("version", "")
            if not version:
                continue
            # Extract name from path: "node_modules/@scope/name" → "@scope/name"
            parts = pkg_path.split("node_modules/")
            name = parts[-1] if parts else pkg_path
            # #318: the folder name is what the project calls the package;
            # "name" is the package installed there — an alias
            # ("string-width-cjs" → string-width) or an override
            # ("@azure/identity": "npm:useless-module@1.0.0").
            real = info.get("name")
            alias = ""
            if isinstance(real, str) and real and real != name:
                alias, name = name, real
            # More than one "node_modules/" = a nested copy another
            # package pins for itself (position in the tree,
            # not the name, decides what a declaration compares against).
            nested = len(parts) > 2
            # npm lockfile v2/v3 provenance: dev/devOptional = build
            # tooling that never ships (CycloneDX "excluded"), optional =
            # may be absent at runtime ("optional"); else production tree.
            if info.get("dev") or info.get("devOptional"):
                scope = "excluded"
            elif info.get("optional"):
                scope = "optional"
            else:
                scope = "required"
            if name:
                deps.append(Dependency(
                    name=name,
                    version=version,
                    ecosystem="npm",
                    purl=_make_purl("npm", name, version),
                    scope=scope,
                    nested=nested,
                    properties={"npm-alias": alias} if alias else {},
                    aliases=[alias] if alias else [],
                    # #319: what the lockfile states, nothing looked up
                    license=npm_license(info.get("license")) or None,
                    license_origin=path.name,
                    hashes=sri_hashes(info.get("integrity")),
                ))
    else:
        # v1 fallback: "dependencies" dict
        for name, info in data.get("dependencies", {}).items():
            if not isinstance(info, dict):
                continue
            version = str(info.get("version", ""))
            alias = ""
            if version.startswith("npm:"):         # "npm:string-width@4.2.3"
                real, _, version = version[4:].rpartition("@")
                if real and real != name:
                    alias, name = name, real
            if name and version:
                deps.append(Dependency(
                    name=name,
                    version=version,
                    ecosystem="npm",
                    purl=_make_purl("npm", name, version),
                    properties={"npm-alias": alias} if alias else {},
                    aliases=[alias] if alias else [],
                    license_origin=path.name,
                    hashes=sri_hashes(info.get("integrity")),
                ))

    logger.info("Found %d dependencies in %s", len(deps), path)
    return deps


_YARN_ENTRY = re.compile(r'^"?(@?[^@\s"][^"]*?)@')
_YARN_VERSION = re.compile(r'^\s+version\s+"(.+)"')
#: Yarn Classic: ``  integrity sha512-<base64>`` (#417).
_YARN_INTEGRITY = re.compile(r'^\s+integrity\s+"?([^"\s]+)"?\s*$')
#: Yarn Berry (v2+, ``__metadata: version: N``) writes ``version: 4.4.0`` —
#: a colon, no quotes. Without this line the reader saw NOTHING in a Berry
#: lockfile: measured on streamlit's frontend (1,591 entries) the collector
#: reported 0 from yarn.lock and 167 from package.json manifests, the suite
#: 1,573 (twin comparison, kettenlauf schnell #67, 15.09.2026).
_YARN_VERSION_BERRY = re.compile(r'^\s+version:\s+"?([^"\s]+)"?\s*$')
#: Berry protocols that point at the customer's OWN tree, never at a
#: third-party package: workspace members, links and portals.
_YARN_LOCAL_PROTOCOLS = ("@workspace:", "@link:", "@portal:")


def scan_yarn_lock(path: Path) -> list[Dependency]:
    """Parse a yarn.lock — Yarn Classic (v1) and Berry (v2+) text formats.

    Names, resolved versions and the integrity; what only devDependencies of
    the project's package.json files reach is excluded (#491, sbom/
    yarn_scopes.py: an internal graph, never written into the bill).
    """
    deps: list[Dependency] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        logger.warning("Failed to read %s: %s", path, exc)
        return deps

    current_name: str | None = None
    seen: set[str] = set()
    last: Dependency | None = None      # the entry an integrity line belongs to

    for line in lines:
        if not line or line.startswith("#"):
            continue
        if not line.startswith(" "):
            last = None
            # Entry header: classic "name@range, name@range:" (quoted or
            # bare), berry "name@npm:range": — or __metadata / a local
            # workspace entry, which name nothing third-party.
            entry_match = _YARN_ENTRY.match(line)
            if entry_match is None or any(p in line for p in _YARN_LOCAL_PROTOCOLS):
                current_name = None
            else:
                current_name = entry_match.group(1)
            continue
        # #417: Yarn Classic states the npm integrity of the tarball. Berry's
        # "checksum:" is the hash of yarn's own cache archive, not of the
        # package (measured: @11ty/gray-matter 1.0.0, Berry e3767a3c…, npm
        # sha512 ee624997…) and is not taken over.
        integrity = _YARN_INTEGRITY.match(line)
        if integrity and last is not None and not last.hashes:
            last.hashes = sri_hashes(integrity.group(1))
            continue
        # Version line under current entry (classic or berry spelling)
        version_match = _YARN_VERSION.match(line) or _YARN_VERSION_BERRY.match(line)
        if version_match and current_name:
            version = version_match.group(1)
            key = f"{current_name}@{version}"
            if key not in seen:
                seen.add(key)
                last = Dependency(
                    name=current_name,
                    version=version,
                    ecosystem="npm",
                    purl=_make_purl("npm", current_name, version),
                )
                deps.append(last)
            current_name = None

    from jochwacht_sbom.sbom.yarn_scopes import DEV_REASON, YarnScopes

    scopes = YarnScopes.read(path, lines)
    dev = scopes.decide(is_test_material_part)
    if scopes.unsupported:
        tree.note_lock_unscoped(path, scopes.unsupported)
    for dep in deps:
        if f"{dep.name}@{dep.version}" in dev:
            dep.scope, dep.scope_reason = "excluded", DEV_REASON
    logger.info("Found %d dependencies in %s (%d development only)", len(deps), path, len(dev))
    return deps


_PNPM_ENV_KEYS = frozenset({"packageManagerDependencies", "configDependencies"})


def _pnpm_env_document(data: dict[str, object]) -> bool:
    """Whether a pnpm-lock.yaml document is pnpm's own environment: every
    importer names only the package manager and pnpm's config dependencies."""
    importers = data.get("importers")
    if not isinstance(importers, dict) or not importers:
        return False
    return all(isinstance(imp, dict) and set(imp) <= _PNPM_ENV_KEYS
               for imp in importers.values())


def _pnpm_key(name: str, ref: object) -> str:
    """The snapshot key a dependency reference points to: "name@version"
    with its peer suffix; an alias names its own package ("string-width-cjs":
    "string-width@4.2.3"). The peer suffix "7.26.8(@babel/core@7.26.9)" holds
    an "@" too and is no alias: only the part before it is looked at."""
    text = str(ref)
    return text if "@" in _pnpm_base(text)[1:] else f"{name}@{text}"


def _pnpm_base(key: str) -> str:
    """A snapshot key without its peer suffix: the packages key."""
    return key.split("(", 1)[0]


#: lockfile 5: "/name/1.2.3", "/@scope/name/1.2.3_react@18.2.0" — the
#: name holds no "@" after its scope and a "/" separates the version
_PNPM_V5_KEY = re.compile(r"^/((?:@[^/]+/)?[^/@]+)/([^/]+)$")


def _pnpm_name_version(key: str) -> tuple[str, str]:
    """Name and version of a packages key of every lockfile format (#490):
    5 "/name/1.2.3_peer", 6 "/name@1.2.3(peer@1)", 9 "name@1.2.3". Lockfile
    6 was read as 5 until #490: vite 627159d (lockfile 6.0) gave 314 of
    1268 packages, scoped ones with a wrong name ("@algolia" with the version
    "autocomplete-core@1.9.3(…)"), unscoped ones not at all."""
    v5 = _PNPM_V5_KEY.match(key)
    if v5:
        return v5.group(1), v5.group(2).split("_")[0]
    base = _pnpm_base(key[1:] if key.startswith("/") else key)
    if "@" not in base[1:]:
        return "", ""
    name, _, version = base.rpartition("@")
    return name, version


def _pnpm_scopes(data: dict[str, object]) -> dict[str, str]:
    """#490: scope per packages key of one lockfile document.

    Lockfile 9 has no dev mark per package; what an importer reaches through
    its dependencies or optionalDependencies (following the snapshots) is
    shipped, what only its devDependencies reach is "excluded". A shipped
    package only optional dependencies reach, marked ``optional: true`` in
    its snapshot, is "optional". Lockfile 5/6 states ``dev: true`` and
    ``optional: true`` per package. Shipped packages get no entry: they keep
    the default, so the folder rule for test material still applies."""
    scopes: dict[str, str] = {}
    packages = data.get("packages")
    snapshots = data.get("snapshots")
    importers = data.get("importers")
    if not isinstance(snapshots, dict) or not isinstance(importers, dict):
        for key, entry in (packages.items() if isinstance(packages, dict) else ()):
            if isinstance(entry, dict):
                if entry.get("dev") is True:
                    scopes[key] = "excluded"
                elif entry.get("optional") is True:
                    scopes[key] = "optional"
        return scopes

    def walk(starts: list[str]) -> set[str]:
        seen: set[str] = set()
        todo = list(starts)
        while todo:
            key = todo.pop()
            if key in seen or key not in snapshots:
                continue
            seen.add(key)
            snap = snapshots[key]
            if not isinstance(snap, dict):
                continue
            for section in ("dependencies", "optionalDependencies"):
                refs = snap.get(section)
                if isinstance(refs, dict):
                    todo.extend(_pnpm_key(n, r) for n, r in refs.items()
                                if not str(r).startswith(("link:", "file:")))
        return seen

    starts: dict[str, list[str]] = {"ship": [], "dev": []}
    for where, importer in importers.items():
        if not isinstance(importer, dict):
            continue
        # a workspace package in test material (vite
        # packages/vite/src/node/__tests__) ships nothing: the one folder
        # rule, as for every other file (#487)
        test = any(is_test_material_part(part) for part in str(where).split("/"))
        for section, kind in (("dependencies", "dev" if test else "ship"),
                              ("optionalDependencies", "dev" if test else "ship"),
                              ("devDependencies", "dev")):
            refs = importer.get(section)
            for name, spec in (refs.items() if isinstance(refs, dict) else ()):
                ref = spec.get("version") if isinstance(spec, dict) else spec
                if ref and not str(ref).startswith(("link:", "file:")):
                    starts[kind].append(_pnpm_key(name, ref))
    shipped = walk(starts["ship"])
    shipped_base = {_pnpm_base(k) for k in shipped}
    for key in walk(starts["dev"]) - shipped:
        if _pnpm_base(key) not in shipped_base:
            scopes[_pnpm_base(key)] = "excluded"
    def is_optional(key: str) -> bool:
        snap = snapshots.get(key)
        return isinstance(snap, dict) and snap.get("optional") is True

    optional = {_pnpm_base(k) for k in shipped if is_optional(k)}
    required = {_pnpm_base(k) for k in shipped if not is_optional(k)}
    for base in optional - required:
        scopes[base] = "optional"
    return scopes


def scan_pnpm_lock_yaml(path: Path) -> list[Dependency]:
    """Parse a pnpm pnpm-lock.yaml file (v6 and v9 formats).

    pnpm 9.7 and later may write two YAML documents (#300, home-assistant/core
    ``tests/e2e/pnpm-lock.yaml``): first the lockfile of pnpm's own
    environment (``packageManagerDependencies``, ``configDependencies`` —
    pnpm itself for every platform, not the project's), then the project's.
    The project's documents are read; pnpm's own environment is not the
    product."""
    deps: list[Dependency] = []
    try:
        documents = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
    except (yaml.YAMLError, OSError) as exc:
        _not_understood(path, exc)
        return deps

    packages: dict[str, object] = {}
    scopes: dict[str, str] = {}
    for data in documents:
        if isinstance(data, dict) and not _pnpm_env_document(data):
            found = data.get("packages")
            if isinstance(found, dict):
                packages.update(found)
            scopes.update(_pnpm_scopes(data))
    # several peer variants of one package are one component; the broadest
    # scope among them wins (a variant shipped anywhere is shipped)
    rank = {"excluded": 0, "optional": 1, "": 2}
    found: dict[tuple[str, str], Dependency] = {}
    for key, entry in packages.items():
        name, version = _pnpm_name_version(key)
        if not name or not version:
            continue
        # Skip workspace/local packages (file: protocol, link: protocol)
        if version.startswith(("file:", "link:")):
            continue
        scope = scopes.get(key, "")
        have = found.get((name, version))
        if have is not None:
            if rank.get(scope, 2) > rank.get(have.scope, 2):
                have.scope = scope
            continue
        # #417: resolution.integrity is the npm integrity of the tarball; a
        # git or tarball resolution without it gets none
        resolution = entry.get("resolution") if isinstance(entry, dict) else None
        dep = Dependency(
            name=name,
            version=version,
            ecosystem="npm",
            purl=_make_purl("npm", name, version),
            hashes=sri_hashes(resolution.get("integrity")
                              if isinstance(resolution, dict) else None),
            scope=scope,
        )
        found[(name, version)] = dep
        deps.append(dep)

    logger.info("Found %d dependencies in %s", len(deps), path)
    return deps


def _gradle_ships(configuration: str) -> bool:
    """Whether a Gradle configuration goes into the product (#508): a
    runtime classpath (also of a variant, releaseRuntimeClasspath) that is
    not one of the tests (testRuntimeClasspath, androidTestRuntimeClasspath,
    testFixturesRuntimeClasspath)."""
    return (re.search(r"(^r|R)untimeClasspath$", configuration) is not None
            and "test" not in configuration.lower())


def _gradle_compile_only(configuration: str) -> bool:
    """A compile classpath that is not one of the tests (#508): what stands
    there and on no runtime classpath is compileOnly, Maven's provided."""
    return (re.search(r"(^c|C)ompileClasspath$", configuration) is not None
            and "test" not in configuration.lower())


#: #508 (coordination 05.12.2026): compileOnly as Maven's provided
GRADLE_COMPILE_ONLY = "gradle compileOnly: on the compile classpath only, not shipped"


def scan_gradle_lockfile(path: Path) -> list[Dependency]:
    """Parse a Gradle gradle.lockfile (text format)."""
    deps: list[Dependency] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        logger.warning("Failed to read %s: %s", path, exc)
        return deps

    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        # Format: group:artifact:version=configuration(s)
        entry, _, confs = stripped.partition("=")
        parts = entry.strip().split(":")
        if len(parts) == 3:
            group, artifact, version = parts
            name = f"{group}/{artifact}"
            dep = Dependency(
                name=name,
                version=version,
                ecosystem="maven",
                purl=_make_purl("maven", name, version),
            )
            configurations = sorted(c.strip() for c in confs.split(",") if c.strip())
            if configurations and not any(map(_gradle_ships, configurations)) \
                    and any(map(_gradle_compile_only, configurations)):
                # solr: nine annotations (bnd, osgi, spotbugs) compileOnly
                dep.scope, dep.scope_reason = "excluded", GRADLE_COMPILE_ONLY
            elif configurations and not any(map(_gradle_ships, configurations)):
                # #508: only in test classpaths, annotation processors or
                # build tools (solr: 106 of 450, ratDeps, swaggerBuild …)
                dep.scope = "excluded"
                dep.scope_reason = ("gradle.lockfile: only in " + ", ".join(configurations)
                                    + "; not shipped")
            deps.append(dep)

    logger.info("Found %d dependencies in %s", len(deps), path)
    return deps


_MAVEN_NS = "{http://maven.apache.org/POM/4.0.0}"


def _get_pom_own_group_id(root: Element, ns: str) -> str:
    """Extract the project's own groupId from a pom.xml root element.

    Falls back to the parent groupId if the project does not declare its own.
    Returns an empty string if neither is found.
    """
    # Direct <groupId> at the project level (not inside <dependencies>)
    group_el = root.find(f"{ns}groupId")
    if group_el is not None and group_el.text:
        return group_el.text.strip()
    # Inherit from <parent><groupId>
    parent_el = root.find(f"{ns}parent")
    if parent_el is not None:
        parent_group_el = parent_el.find(f"{ns}groupId")
        if parent_group_el is not None and parent_group_el.text:
            return parent_group_el.text.strip()
    return ""


MAVEN_PLUGIN_REASON = "pom.xml plugin dependency: a tool to build with, not shipped"
#: Maven scopes whose dependency does not ship with the product (C, 05.12.2026)
MAVEN_NOT_SHIPPED = {
    "test": "pom.xml scope test: needed for tests only, not shipped",
    "provided": "pom.xml scope provided: supplied by the runtime environment, not shipped",
    "system": "pom.xml scope system: local jar, not resolved",
}


#: How a pom names the version of a module of the same build.
_OWN_VERSION_REFS = frozenset({"${project.version}", "${version}", "${pom.version}"})


def _pom_text(el: Element | None) -> str:
    return el.text.strip() if el is not None and el.text else ""


_BUILD_ROOT_FILES = ("pom.xml", "settings.gradle", "settings.gradle.kts")


def _single_module(folder: Path) -> bool:
    """Whether the pom.xml in *folder* is a build of one module: no pom.xml
    or Gradle settings above it, no pom.xml below it (#505). Such a build
    has no own modules a dependency of its own group could be: commons-lang
    tests with commons-text, same group, another project."""
    if any((folder.parent / f).is_file() for f in _BUILD_ROOT_FILES):
        return False
    for dirpath, dirnames, filenames in os.walk(folder):
        dirnames[:] = [d for d in dirnames if not d.startswith(".")
                       and d not in ("node_modules", "target")]
        if Path(dirpath) != folder and "pom.xml" in filenames:
            return False
    return not any((folder / f).is_file() for f in _BUILD_ROOT_FILES[1:])


#: Why a parent pom was not read (#509, coordination 05.12.2026).
POM_PARENT_OUTSIDE = "parent pom outside the scanned folder"
POM_PARENT_REPOSITORY = "parent pom from a repository, not fetched"


def _pom_parents(path: Path, root: Element, ns: str, scan_root: Path | None,
                 limit: int = 10) -> tuple[list[Element], str]:
    """The parent poms of *root* in the scanned folder (#509): followed by
    ``<relativePath>`` (``../pom.xml`` by default) while the file found is
    the parent the pom names (same groupId and artifactId). Nothing above
    the scanned folder is read (coordination 05.12.2026: the customer scans
    what they name). Returns the parents read and, for the first one not
    read, "g:a:v (reason)"; "" when the chain ends with no parent."""
    out: list[Element] = []
    here, el, n = path, root, ns
    for _ in range(limit):
        parent = el.find(f"{n}parent")
        if parent is None:
            return out, ""
        coord = ":".join(_pom_text(parent.find(f"{n}{t}"))
                         for t in ("groupId", "artifactId", "version"))
        rel = _pom_text(parent.find(f"{n}relativePath")) or "../pom.xml"
        candidate = here.parent / rel
        if candidate.is_dir():
            candidate = candidate / "pom.xml"
        try:
            candidate = candidate.resolve()
        except (OSError, RuntimeError):
            return out, f"{coord} ({POM_PARENT_REPOSITORY})"
        if scan_root is not None and not candidate.is_relative_to(scan_root.resolve()):
            # a parent the pom names may still sit above, in the checkout:
            # it is outside what the customer scans either way
            return out, f"{coord} ({POM_PARENT_OUTSIDE})"
        try:
            doc = xmlsafe.parse(candidate) if candidate.is_file() else None
        except (ParseError, OSError):
            doc = None
        found = doc.getroot() if doc is not None else None
        fn = (_MAVEN_NS if found is not None and found.tag.startswith("{") else "")
        if found is None or (
                _pom_text(found.find(f"{fn}artifactId")) != _pom_text(parent.find(f"{n}artifactId"))
                or _get_pom_own_group_id(found, fn) != _pom_text(parent.find(f"{n}groupId"))):
            return out, f"{coord} ({POM_PARENT_REPOSITORY})"
        out.append(found)
        here, el, n = candidate, found, fn
    return out, ""


def scan_pom_xml(path: Path, root: Path | None = None) -> list[Dependency]:
    """Parse a Maven pom.xml file for <dependency> elements.

    The ``<scope>`` decides (C, 05.12.2026): test, provided and system
    ship nothing (excluded, with the scope as the reason), compile and
    runtime are required; import (a BOM) is no dependency. A version
    ``${property}`` is resolved from the properties of the same file; if
    it stays open, the dependency still counts, its range is the
    placeholder (commons-lang's seven test dependencies were 4 required,
    3 optional through the pipeline, which reads no scope).

    Skips:
    - ``${...}`` in groupId or artifactId, and every
      ``<dependencyManagement>`` entry (a pin, not a use).

    A dependency of a build plugin is a tool to build with: excluded.
    - Self-references: dependencies whose groupId matches the project's
      own groupId (internal submodule references).
    """
    scan_root = root          # *root* below is the pom's root element
    deps: list[Dependency] = []
    try:
        doc = xmlsafe.parse(path)   # no DOCTYPE, no entities
    except (ParseError, OSError) as exc:
        _not_understood(path, exc)
        return deps

    root = doc.getroot()
    # Detect namespace — some pom.xml files use the Maven namespace, some don't
    ns = _MAVEN_NS if root.tag.startswith("{") else ""

    own_group_id = _get_pom_own_group_id(root, ns)
    single = _single_module(path.parent)
    own_version = _pom_text(root.find(f"{ns}version"))
    # #509: the local parent chain (relativePath) gives properties and
    # managed versions, the child's own win
    parents, unread = _pom_parents(path, root, ns, scan_root)
    if unread:
        tree.note_pom_parent_unread(unread)
    chain = [root, *parents]
    props: dict[str, str] = {}
    pinned: dict[str, str] = {}
    for el in reversed(chain):
        n = _MAVEN_NS if el.tag.startswith("{") else ""
        props_el = el.find(f"{n}properties")
        for prop in (list(props_el) if props_el is not None else []):
            props[prop.tag.replace(n, "")] = _pom_text(prop)
        version_text = _pom_text(el.find(f"{n}version")) or _pom_text(
            el.find(f"{n}parent/{n}version"))
        if version_text:
            props["project.version"] = version_text
        for m in el.findall(f"{n}dependencyManagement/{n}dependencies/{n}dependency"):
            key = f"{_pom_text(m.find(f'{n}groupId'))}/{_pom_text(m.find(f'{n}artifactId'))}"
            if _pom_text(m.find(f"{n}version")) and _pom_text(m.find(f"{n}scope")) != "import":
                pinned[key] = _pom_text(m.find(f"{n}version"))
    managed = {id(d) for m in root.iter(f"{ns}dependencyManagement")
               for d in m.iter(f"{ns}dependency")}
    for_plugins = {id(d) for pl in root.iter(f"{ns}plugin")
                   for d in pl.iter(f"{ns}dependency")}

    def resolve(text: str) -> str:
        return re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m[1], m[0]), text)

    for dep_elem in root.iter(f"{ns}dependency"):
        group_id = _pom_text(dep_elem.find(f"{ns}groupId"))
        artifact_id = _pom_text(dep_elem.find(f"{ns}artifactId"))
        raw = _pom_text(dep_elem.find(f"{ns}version"))
        if not raw and id(dep_elem) not in managed:
            raw = pinned.get(f"{group_id}/{artifact_id}", "")   # #509
        version = resolve(raw)
        scope = _pom_text(dep_elem.find(f"{ns}scope")).lower()

        if not group_id or not artifact_id:
            continue
        if "${" in group_id or "${" in artifact_id or scope == "import":
            continue
        open_version = "${" in version
        if id(dep_elem) in managed:
            continue
        # Skip self-references (project's own submodules): released with
        # the project's own version, or the same group in a build of several
        # modules. A build of one module has no others (#505: commons-lang
        # tests with commons-text 1.15.0, same group, another project).
        if raw in _OWN_VERSION_REFS:
            continue           # released with this project: one of its modules
        if own_group_id and group_id == own_group_id and (
                not single or (own_version and raw == own_version)):
            continue

        name = f"{group_id}/{artifact_id}"
        dep = Dependency(
            name=name,
            version="" if open_version else version,
            ecosystem="maven",
            purl=(_make_purl("maven", name, version) if version and not open_version
                  else f"pkg:maven/{name}"),
            declared_range=version if open_version else "",
        )
        if not version or open_version:
            tree.note_version_managed(name)
            if unread:
                dep.properties["not-resolved-reason"] = unread   # #509
        if id(dep_elem) in for_plugins:
            dep.scope = "excluded"
            dep.scope_reason = MAVEN_PLUGIN_REASON
        elif scope in MAVEN_NOT_SHIPPED:
            dep.scope = "excluded"
            dep.scope_reason = MAVEN_NOT_SHIPPED[scope]
        deps.append(dep)

    logger.info("Found %d dependencies in %s", len(deps), path)
    return deps


#: What the bill says of a Go version that is not the built one.
GO_UNRESOLVED = "go.mod requirement; the built set needs the Go toolchain"
#: The closing note of a Go run without toolchain and without vendor/ (#368).
GO_TOOL_MISSING = ("Go toolchain missing: the Go part of the bill is imprecise "
                   "(go.mod requirements, not the built modules). "
                   "Create the bill with Go installed.")
#: #498: the same note when Go is installed but older than go.mod asks for.
GO_TOOL_TOO_OLD = ("Go toolchain too old: the Go part of the bill is imprecise "
                   "(go.mod requirements, not the built modules). "
                   "Create the bill with Go {needed} or newer installed.")


def _go_text(file: Path, directory: Path) -> str | None:
    """*file* as text when it is a regular file inside *directory* (links
    resolved) and not over the reading limit; ``None`` otherwise."""
    try:
        # resolved: the run may name the folder relatively ("jochwacht-sbom coredns")
        if not _inside_root(file, directory.resolve()) or not file.is_file():
            return None
        if file.stat().st_size > MAX_LOCKFILE or too_large(file):
            note_skipped(file)
            return None
        return file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _go_version(raw: str) -> str:
    return raw[1:] if raw.startswith("v") else raw


def _go_dep(name: str, version: str) -> Dependency:
    return Dependency(name=name, version=version, ecosystem="golang",
                      purl=_make_purl("golang", name, version))


def parse_go_mod(text: str) -> dict[str, object]:
    """The parts of a go.mod the collector needs: ``go`` and ``toolchain``
    lines, ``require`` (path → version) and ``replace`` (path or
    (path, version) → (new path, new version; "" for a directory))."""
    go_line, toolchain = "", ""
    require: dict[str, str] = {}
    replace: dict[tuple[str, str], tuple[str, str]] = {}
    block = ""
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if block:
            if line == ")":
                block = ""
                continue
            words = line.split()
        else:
            words = line.split()
            if len(words) >= 2 and words[1] == "(" and words[0] in ("require", "replace"):
                block = words[0]
                continue
            head, words = words[0], words[1:]
            if head == "go" and words:
                go_line = words[0]
            elif head == "toolchain" and words:
                toolchain = words[0]
            elif head in ("require", "replace"):
                _go_mod_entry(head, words, require, replace)
            continue
        _go_mod_entry(block, words, require, replace)
    return {"go": go_line, "toolchain": toolchain, "require": require, "replace": replace}


def _go_mod_entry(kind: str, words: list[str], require: dict[str, str],
                  replace: dict[tuple[str, str], tuple[str, str]]) -> None:
    if kind == "require" and len(words) >= 2:
        require[words[0]] = words[1]
    elif kind == "replace" and "=>" in words:
        i = words.index("=>")
        old, new = words[:i], words[i + 1:]
        if not old or not new:
            return
        key = (old[0], old[1] if len(old) > 1 else "")
        replace[key] = (new[0], new[1] if len(new) > 1 else "")


def _replaced(name: str, version: str,
              replace: dict[tuple[str, str], tuple[str, str]]) -> tuple[str, str]:
    """The module that is built for *name* at *version*: a module replacement
    names the replacement; a directory replacement keeps the original."""
    new = replace.get((name, version)) or replace.get((name, ""))
    if new and new[1]:
        return new
    return name, version


def scan_go_mod_requirements(directory: Path) -> list[Dependency]:
    """Without toolchain and vendor/: the ``require`` lines of go.mod, one
    version per module (from Go 1.17 on go.mod lists every module of the
    build at its selected version), each marked as not resolved."""
    text = _go_text(directory / "go.mod", directory)
    if text is None:
        return []
    mod = parse_go_mod(text)
    replace = mod["replace"]
    assert isinstance(replace, dict)
    require = mod["require"]
    assert isinstance(require, dict)
    deps: list[Dependency] = []
    for name, version in require.items():
        built, built_version = _replaced(name, version, replace)
        dep = _go_dep(built, _go_version(built_version))
        dep.versions_unresolved = True
        dep.properties["version-unresolved"] = GO_UNRESOLVED
        deps.append(dep)
    return deps


def scan_vendor_modules(directory: Path) -> list[Dependency] | None:
    """``vendor/modules.txt``: the modules Go vendored packages from — the
    build's own list, read without toolchain. A module line without a package
    line below it is required but not built and is left out. ``None`` = no
    readable vendor/modules.txt."""
    text = _go_text(directory / "vendor" / "modules.txt", directory)
    if text is None:
        return None
    deps: list[Dependency] = []
    seen: set[tuple[str, str]] = set()
    current: tuple[str, str] | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("## ") or not line:
            continue
        if line.startswith("# "):
            words = line[2:].split()
            current = None
            if "=>" in words:
                i = words.index("=>")
                old, new = words[:i], words[i + 1:]
                if len(new) >= 2:                      # module replacement
                    current = (new[0], _go_version(new[1]))
                elif len(old) >= 2:                    # directory replacement
                    current = (old[0], _go_version(old[1]))
            elif len(words) >= 2:
                current = (words[0], _go_version(words[1]))
            continue
        # a package line: the module above it is built
        if current is not None and current not in seen:
            seen.add(current)
            deps.append(_go_dep(*current))
    return deps


#: The property a Go module's ``h1:`` from go.sum is written to (#417,
#: coordination 04.12.2026): the Go directory hash (SHA-256 over the module
#: tree, base64), no checksum of a file — never in CycloneDX ``hashes``.
GO_H1_PROPERTY = "go-h1"
_GO_H1 = re.compile(r"h1:[A-Za-z0-9+/]{43}=")


def go_sum_h1(path: Path) -> dict[tuple[str, str], str]:
    """``(module, version without v) -> "h1:…"`` of the module lines of a
    go.sum; a ``/go.mod`` line is the hash of the go.mod alone, never taken."""
    out: dict[tuple[str, str], str] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return out
    for line in lines:
        parts = line.split()
        if (len(parts) == 3 and not parts[1].endswith("/go.mod")
                and _GO_H1.fullmatch(parts[2])):
            out.setdefault((parts[0], _go_version(parts[1])), parts[2])
    return out


def _with_go_h1(deps: list[Dependency], go_sum: Path) -> list[Dependency]:
    """Each Go module the go.sum beside it hashes carries its ``h1:`` as the
    property ``jochwacht:go-h1`` (#417); the standard library has none."""
    if not tree.is_file(go_sum):
        return deps
    h1 = go_sum_h1(go_sum)
    for dep in deps:
        found = h1.get((dep.name, dep.version)) if dep.ecosystem == "golang" else None
        if found:
            dep.properties[GO_H1_PROPERTY] = found
    return deps


def scan_go_sum_orphan(path: Path) -> list[Dependency]:
    """A go.sum without go.mod beside it (with go.mod the go.mod reader runs).
    Only lines with a module hash (never the ``/go.mod``-only lines), one
    version per module — the highest — as optional and not resolved."""
    if (path.parent / "go.mod").is_file():
        return []
    best: dict[str, str] = {}
    for dep in scan_go_sum(path, with_go_mod_lines=False):
        if dep.name not in best or _go_semver_key(dep.version) > _go_semver_key(best[dep.name]):
            best[dep.name] = dep.version
    deps: list[Dependency] = []
    for name, version in best.items():
        dep = _go_dep(name, version)
        dep.scope = "optional"
        dep.versions_unresolved = True
        dep.properties["version-unresolved"] = "go.sum without go.mod"
        deps.append(dep)
    return _with_go_h1(deps, path)


def _go_semver_key(version: str) -> tuple[tuple[int, ...], int, str]:
    core, _, pre = version.split("+", 1)[0].partition("-")
    nums = tuple(int(x) if x.isdigit() else 0 for x in core.split("."))
    return nums, 0 if pre else 1, pre


def _go_needs_newer(directory: Path) -> str:
    """#498: the reason from the go line, not from go's error text. syncthing
    76540b6 (go 1.26.2) with Go 1.22.2 installed got the raw "go list failed
    (… unknown block type: tool)" — Go 1.22 failed on the tool block before
    it compared versions — while caddy, in the same situation, got the plain
    sentence. "" when go.mod asks for no newer Go than the installed one."""
    text = _go_text(directory / "go.mod", directory)
    if text is None:
        return ""
    needed = str(parse_go_mod(text)["go"])
    ok, out = _run_go(["env", "GOVERSION"], directory)
    local = out.strip()
    if not (ok and needed and re.fullmatch(r"go\d+\.\d+(\.\d+)?", local)
            and re.fullmatch(r"\d+(\.\d+)*", needed)):
        return ""
    if _go_semver_key(needed) <= _go_semver_key(local[2:]):
        return ""
    return (f"go.mod asks for Go {needed}, the installed toolchain is {local[2:]}, and "
            "the collector never lets go download one")


def go_stdlib(directory: Path, *, toolchain_used: bool) -> Dependency | None:
    """The Go standard library as a component (``pkg:golang/stdlib@1.22.4``,
    as OSV names it, #369). Its version: the toolchain that resolved the
    build; else the ``toolchain`` line of go.mod; else a three-part ``go``
    line. A bare ``go 1.22`` gives no version: the component stays, with
    the floor and the note that the version is not resolved."""
    text = _go_text(directory / "go.mod", directory)
    if text is None:
        return None
    mod = parse_go_mod(text)
    go_line, toolchain = str(mod["go"]), str(mod["toolchain"])
    version, source = "", ""
    if toolchain_used:
        ok, out = _run_go(["env", "GOVERSION"], directory)
        found = out.strip()
        if ok and re.fullmatch(r"go\d+\.\d+(\.\d+)?", found):
            version, source = found[2:], f"the Go toolchain of the scan ({found})"
    if not version and re.fullmatch(r"go\d+\.\d+\.\d+", toolchain):
        version, source = toolchain[2:], f"go.mod: toolchain {toolchain}"
    if not version and re.fullmatch(r"\d+\.\d+\.\d+", go_line):
        version, source = go_line, f"go.mod: go {go_line}"
    dep = _go_dep("stdlib", version)
    if version:
        dep.properties["go-version-source"] = source
    else:
        dep.versions_unresolved = True
        dep.declared_range = f">={go_line}" if go_line else ""
        dep.properties["version-unresolved"] = (
            f"go.mod names only go {go_line}" if go_line else "go.mod names no Go version")
    return dep


def scan_go_sum(path: Path, *, with_go_mod_lines: bool = True) -> list[Dependency]:
    """Parse a Go go.sum file (every version it names)."""
    deps: list[Dependency] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        logger.warning("Failed to read %s: %s", path, exc)
        return deps

    seen: set[tuple[str, str]] = set()
    for line in lines:
        parts = line.strip().split()
        if len(parts) < 3:
            continue
        module = parts[0]
        version = parts[1]
        if not with_go_mod_lines and version.endswith("/go.mod"):
            continue
        # Remove /go.mod suffix from version
        version = version.split("/go.mod")[0]
        # Remove v prefix
        version = version.lstrip("v")
        key = (module, version)
        if key not in seen:
            seen.add(key)
            deps.append(Dependency(
                name=module,
                version=version,
                ecosystem="golang",
                purl=_make_purl("golang", module, version),
            ))

    logger.info("Found %d dependencies in %s", len(deps), path)
    return deps


_GO_EXCLUDE_SEGMENTS = frozenset({"testdata", "examples", "example"})


#: The environment of every ``go`` call, over the user's own (coordination
#: and sicherheit-2 G-NET, 14.11.2026). With go's defaults ``go list``
#: downloads missing modules from proxy.golang.org (the names and versions of
#: the project's dependencies leave the machine), asks sum.golang.org, goes
#: direct to a VCS host for GOPRIVATE patterns, and a ``go``/``toolchain``
#: line in go.mod downloads and runs another Go. Offline: only the local
#: module cache is read. ``-mod=readonly``: go.mod and go.sum in the scanned
#: folder are never rewritten (``-mod=mod`` would write into it).
GO_OFFLINE_ENV: dict[str, str] = {
    "GOPROXY": "off",
    "GOTOOLCHAIN": "local",
    "GOSUMDB": "off",
    "GOVCS": "*:off",
    "GOFLAGS": "-mod=readonly",
    "GONOPROXY": "",
    "GONOSUMDB": "",
    "GOPRIVATE": "",
}

#: Why the last ``go`` call failed, in the customer's words ("" = it did not
#: fail). Read by :func:`scan_go` for the named warning of the fallback.
_go_failure: list[str] = []


def _go_failure_reason(stderr: str) -> str:
    text = " ".join(stderr.split())
    if "GOTOOLCHAIN=local" in text or "requires go >=" in text:
        return ("go.mod asks for a newer Go toolchain than the installed one, and the "
                "collector never lets go download one")
    if "GOPROXY=off" in text or "module lookup disabled" in text:
        return ("modules the project needs are missing from the local Go module cache, and "
                "the collector never lets go download them; run `go mod download` yourself "
                "to fill the cache, then scan again")
    return f"go list failed ({text[:160]})" if text else "go list failed"


def _run_go(args: list[str], cwd: Path, timeout: float = 180.0) -> tuple[bool, str]:
    """Run ``go <args>`` in *cwd*, offline and non-writing (:data:`GO_OFFLINE_ENV`).
    (ok, stdout)."""
    if shutil.which("go") is None:
        return False, ""
    try:
        proc = subprocess.run(  # noqa: S603,S607 — fixed args, no user text
            ["go", *args], cwd=str(cwd), capture_output=True, text=True,
            encoding="utf-8", errors="replace",   # go writes UTF-8, whatever the locale
            timeout=timeout, env={**os.environ, **GO_OFFLINE_ENV},
        )
    except (subprocess.SubprocessError, OSError) as exc:
        logger.info("go %s unusable (%s)", args[0] if args else "", exc)
        _go_failure[:] = [f"go could not be run ({type(exc).__name__})"]
        return False, ""
    if proc.returncode != 0:
        logger.info("go %s exit %s: %s", " ".join(args[:2]),
                    proc.returncode, proc.stderr[:200])
        _go_failure[:] = [_go_failure_reason(proc.stderr)]
        return False, ""
    return True, proc.stdout


def _go_packages(directory: Path) -> list[tuple[str, str]] | None:
    """All buildable packages of the module as (name, import path).

    ``go list ./...`` skips testdata and ``_``/``.`` directories itself and
    honours build tags. ``None`` = go unusable (fall back); an EMPTY list = a
    module with no buildable package (only go.mod/go.sum, no source) → the
    caller falls back to go.sum, since no linked set can be derived from
    nothing.
    """
    ok, out = _run_go(
        ["list", "-f", "{{.Name}}\t{{.ImportPath}}", "./..."], directory,
    )
    if not ok:
        return None
    pkgs: list[tuple[str, str]] = []
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) != 2:
            continue
        pkgs.append((parts[0].strip(), parts[1].strip()))
    return pkgs


def _go_main_packages(pkgs: list[tuple[str, str]]) -> list[str]:
    """The ``package main`` from *pkgs*, without testdata/examples/_ dirs."""
    mains: list[str] = []
    for name, path in pkgs:
        if name != "main" or not path:
            continue
        segs = path.split("/")
        if any(seg in _GO_EXCLUDE_SEGMENTS or (seg.startswith("_") and len(seg) > 1)
               for seg in segs):
            continue
        mains.append(path)
    return mains


def _go_deps_modules(
    directory: Path, targets: list[str],
) -> list[Dependency] | None:
    """The modules IMPORTED by *targets* (``go list -deps -json``, no tests) —
    the actually linked set, one version per module.

    - ``replace`` directives (``Module.Replace``): name/version name the BUILT
      module (a module replacement resolves to the replacement; a local path
      replace keeps the original, since that is the main module's own code).
    - A partial result (a package carrying ``Error``/``Incomplete``) is NOT
      silently treated as complete → ``None`` (fall back to go.sum).
    - ``None`` = go unusable / error / partial. The own main module (empty
      version, no replace) drops out.
    """
    ok, out = _run_go(["list", "-deps", "-json", *targets], directory)
    if not ok:
        return None
    deps: list[Dependency] = []
    seen: set[tuple[str, str]] = set()
    decoder = json.JSONDecoder()
    i, n = 0, len(out)
    while i < n:
        while i < n and out[i] in " \t\r\n":
            i += 1
        if i >= n:
            break
        try:
            obj, j = decoder.raw_decode(out, i)
        except json.JSONDecodeError:
            break
        i = j
        if not isinstance(obj, dict):
            continue
        if obj.get("Error") or obj.get("Incomplete"):
            logger.info("go list -deps: package error in %s — fall back", directory)
            return None
        module = obj.get("Module")
        if not isinstance(module, dict):
            continue  # stdlib has no module
        orig_path = module.get("Path", "")
        orig_version = module.get("Version", "") or ""
        repl = module.get("Replace")
        if isinstance(repl, dict):
            r_path = repl.get("Path", "") or ""
            r_version = repl.get("Version", "") or ""
            if r_version:  # module replacement: the built module counts
                name, version = r_path or orig_path, r_version
            else:  # local replacement (directory): the main module's own code
                name, version = orig_path, orig_version
        else:
            name, version = orig_path, orig_version
        if not name or not version:  # own main module / unresolvable
            continue
        version = version.lstrip("v")
        key = (name, version)
        if key in seen:
            continue
        seen.add(key)
        deps.append(Dependency(
            name=name, version=version, ecosystem="golang",
            purl=_make_purl("golang", name, version),
        ))
    return deps


def resolve_go_linked(directory: Path) -> list[Dependency] | None:
    """The LINKED Go set for *directory*: ``go list -deps`` from the found
    ``package main`` (pure library: ``./...``), no tests, replaces resolved.
    ``None`` when there is no toolchain / go.mod / buildable package / on an
    error — then the caller falls back to go.sum with a marker.
    """
    if not (directory / "go.mod").is_file() or shutil.which("go") is None:
        return None
    pkgs = _go_packages(directory)
    if not pkgs:  # None (go unusable) or no buildable package
        return None
    mains = _go_main_packages(pkgs)
    targets = mains if mains else ["./..."]
    return _go_deps_modules(directory, targets)


def scan_go(path: Path) -> list[Dependency]:
    """Go dependencies of the module whose go.mod is *path* (#368):

    1. the LINKED set (``go list -deps``) with a usable toolchain;
    2. else ``vendor/modules.txt``, the build's own list;
    3. else the ``require`` lines of go.mod, marked as not resolved (the run
       closes with :data:`GO_TOOL_MISSING`). go.sum is not read: it names
       every version ever considered, ``/go.mod``-only lines included.

    The standard library comes along as ``stdlib`` (#369).
    """
    directory = path.parent
    if path.name == "go.sum":            # called on the go.sum of a module
        path = directory / "go.mod"
    if not path.is_file():
        return scan_go_sum_orphan(directory / "go.sum")
    _go_failure[:] = []
    resolved = resolve_go_linked(directory)
    if resolved is not None:
        logger.info("go list -deps: %d linked modules in %s", len(resolved), directory)
        deps = resolved
    else:
        why = _go_needs_newer(directory) or (_go_failure[0] if _go_failure else "")
        _go_failure[:] = [why] if why else []
        vendored = scan_vendor_modules(directory)
        if vendored is not None:
            logger.info("vendor/modules.txt: %d modules in %s", len(vendored), directory)
            deps = vendored
        else:
            deps = scan_go_mod_requirements(directory)
            for dep in deps:
                dep.versions_unresolved_why = why
            logger.info("go.mod fallback: %d modules in %s (versions unresolved)",
                        len(deps), directory)
    stdlib = go_stdlib(directory, toolchain_used=resolved is not None)
    if stdlib is not None:
        if resolved is None and stdlib.versions_unresolved:
            stdlib.versions_unresolved_why = _go_failure[0] if _go_failure else ""
        deps.append(stdlib)
    return _with_go_h1(deps, directory / "go.sum")


def scan_alire_lock(path: Path) -> list[Dependency]:
    """Parse an Ada/SPARK Alire alire.lock (TOML) file."""
    deps: list[Dependency] = []
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, OSError) as exc:
        _not_understood(path, exc)
        return deps

    # Primary: solution.state.<crate>.version
    solution = data.get("solution", {})
    state = solution.get("state", {})
    for crate_name, info in state.items():
        if isinstance(info, dict):
            version = info.get("version", "")
            if version:
                deps.append(Dependency(
                    name=crate_name,
                    version=version,
                    ecosystem="alire",
                    purl=_make_purl("alire", crate_name, version),
                ))

    # Fallback: depends-on list
    if not deps:
        for entry in data.get("depends-on", []):
            if isinstance(entry, dict):
                for crate_name, version_spec in entry.items():
                    version = str(version_spec).strip("=^~>< ")
                    if crate_name and version:
                        deps.append(Dependency(
                            name=crate_name,
                            version=version,
                            ecosystem="alire",
                            purl=_make_purl("alire", crate_name, version),
                        ))

    logger.info("Found %d dependencies in %s", len(deps), path)
    return deps


# ---------------------------------------------------------------------------
# NuGet / .NET
# ---------------------------------------------------------------------------

#: MSBuild project files that may carry ``<PackageReference>`` (SDK style).
_MSBUILD_PROJECT_SUFFIXES = (".csproj", ".fsproj", ".vbproj")
#: Central Package Management: ``<PackageVersion Include= Version=>`` lives
#: in the nearest Directory.Packages.props above the project.
_NUGET_CPM_FILE = "Directory.Packages.props"
_NUGET_CPM_MAX_UP = 8
#: NuGet version syntax — a bare version is a FLOOR (``>=``), brackets are
#: intervals, ``*`` floats, ``$(...)`` is an MSBuild property.
_NUGET_INTERVAL = re.compile(r"^\s*([\[(])\s*([^,\])\s]*)\s*(?:,\s*([^\])\s]*)\s*)?([\])])\s*$")


def _msbuild_tag(el: Element) -> str:
    """Local tag name — old-style project files carry the MSBuild namespace."""
    tag = el.tag if isinstance(el.tag, str) else ""
    return tag.rsplit("}", 1)[-1]


def _nuget_content_hash(content_hash: object) -> str | None:
    """NuGet ``contentHash`` = base64 SHA-512 of the .nupkg → hex digest."""
    if not isinstance(content_hash, str) or not content_hash.strip():
        return None
    try:
        digest = base64.b64decode(content_hash.strip(), validate=True).hex()
    except (ValueError, binascii.Error):
        return None
    return digest if len(digest) == 128 else None


def scan_packages_lock_json(path: Path) -> list[Dependency]:
    """Parse a NuGet ``packages.lock.json`` (RestorePackagesWithLockFile).

    The lockfile is the resolved truth: per target framework every package
    with ``resolved`` version, ``contentHash`` (SHA-512 of the .nupkg —
    Befund 97) and its own ``dependencies`` map (the edges, rest list C2).
    ``type: Project`` entries are ProjectReferences of the same solution —
    internal, never a third-party component. The same package resolved
    identically for several frameworks is ONE component.
    """
    deps: list[Dependency] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (json.JSONDecodeError, OSError) as exc:
        _not_understood(path, exc)
        return deps
    frameworks = data.get("dependencies") if isinstance(data, dict) else None
    if not isinstance(frameworks, dict):
        logger.warning("No dependencies section in %s", path)
        return deps
    seen: dict[tuple[str, str], Dependency] = {}
    for packages in frameworks.values():
        if not isinstance(packages, dict):
            continue
        for name, info in packages.items():
            if not isinstance(info, dict) or not name:
                continue
            if str(info.get("type", "")).lower() == "project":
                continue
            resolved = str(info.get("resolved") or "").strip()
            if not resolved:
                continue
            key = (name.lower(), resolved)
            rel = info.get("dependencies")
            edges = sorted(str(k) for k in rel) if isinstance(rel, dict) and rel else []
            dep = seen.get(key)
            if dep is None:
                dep = Dependency(
                    name=name,
                    version=resolved,
                    ecosystem="nuget",
                    purl=_make_purl("nuget", name, resolved),
                )
                dep.hash_sha512 = _nuget_content_hash(info.get("contentHash"))
                if edges:
                    dep.dependencies = edges
                seen[key] = dep
                deps.append(dep)
            elif edges:
                dep.dependencies = sorted(set(dep.dependencies or []) | set(edges))
    logger.info("Found %d dependencies in %s", len(deps), path)
    return deps


def nuget_version_fields(raw: str) -> tuple[str, str]:
    """(floor version, declared range) for a ``<PackageReference>`` version.

    NuGet reads a bare ``13.0.3`` as ``>= 13.0.3`` — a floor, honest as a
    manifest minimum. ``[1.2.3]`` is exact, ``[1.0, 2.0)`` has the floor
    ``1.0`` and keeps the range. A floating ``1.0.*``/``*``, an exclusive
    lower bound ``(1.0, )`` or an MSBuild property ``$(PkgVersion)`` carries
    no version we could state — the reference is UNRESOLVED (empty version,
    range kept; order nuget-scanner: never invent a version).
    """
    text = (raw or "").strip()
    if not text:
        return "", ""
    if "$(" in text or "*" in text:
        return "", text
    m = _NUGET_INTERVAL.match(text)
    if m is None:
        return ("", text) if is_version_range(text) else (text, "")
    open_br, low, high, _close = m.groups()
    low = (low or "").strip()
    high = (high or "").strip()
    if high is None or m.group(3) is None:
        # "[1.2.3]" exact pin (single element) — or "[1.2.3" garbage
        return (low, "") if open_br == "[" and low and not is_version_range(low) else ("", text)
    if open_br == "[" and low and not is_version_range(low):
        return low, text
    return "", text


def _central_package_versions(start: Path) -> dict[str, str]:
    """``PackageVersion`` entries of the nearest Directory.Packages.props."""
    current = start
    for _ in range(_NUGET_CPM_MAX_UP):
        props = current / _NUGET_CPM_FILE
        if props.is_file():
            versions: dict[str, str] = {}
            try:
                root = xmlsafe.parse(props).getroot()   # no DOCTYPE, no entities
            except (ParseError, OSError) as exc:
                _not_understood(props, exc)
                return versions
            for el in root.iter():
                if _msbuild_tag(el) == "PackageVersion" and el.get("Include"):
                    versions[el.get("Include", "").lower()] = el.get("Version", "") or ""
            return versions
        if current.parent == current:
            break
        current = current.parent
    return {}


def scan_msbuild_project(path: Path) -> list[Dependency]:
    """Parse ``<PackageReference>`` from a .csproj/.fsproj/.vbproj or a
    Directory.Build.props — declared references, i.e. manifest floors.

    Version comes from the ``Version`` attribute, a ``<Version>`` child, a
    ``VersionOverride``, or Central Package Management
    (Directory.Packages.props). ``Update=`` items only edit references
    declared elsewhere and add nothing. A range, floating or property
    version is kept as ``declared_range`` with an empty version.
    Where a packages.lock.json exists, :func:`prefer_locked` drops these
    floors in favour of the resolved versions.
    """
    deps: list[Dependency] = []
    try:
        root = xmlsafe.parse(path).getroot()   # no DOCTYPE, no entities
    except (ParseError, OSError) as exc:
        _not_understood(path, exc)
        return deps
    central: dict[str, str] | None = None
    for el in root.iter():
        if _msbuild_tag(el) not in ("PackageReference", "GlobalPackageReference"):
            continue
        name = (el.get("Include") or "").strip()
        if not name:
            continue
        raw = (el.get("VersionOverride") or el.get("Version") or "").strip()
        if not raw:
            for child in el:
                if _msbuild_tag(child) == "Version" and child.text:
                    raw = child.text.strip()
                    break
        if not raw:
            if central is None:
                central = _central_package_versions(path.parent)
            raw = central.get(name.lower(), "")
        version, declared_range = nuget_version_fields(raw)
        deps.append(Dependency(
            name=name,
            version=version,
            ecosystem="nuget",
            purl=_make_purl("nuget", name, version),
            source_kind="manifest",
            declared_range=declared_range,
        ))
    logger.info("Found %d dependencies in %s", len(deps), path)
    return deps


def scan_packages_config(path: Path) -> list[Dependency]:
    """Parse the classic NuGet ``packages.config`` (``<package id= version=>``).

    The old format still lives in industrial .NET Framework and
    nanoFramework projects. Versions are the installed ones (resolved);
    ``developmentDependency="true"`` marks build tooling that never ships
    (scope excluded, the npm dev rule).
    """
    deps: list[Dependency] = []
    try:
        root = xmlsafe.parse(path).getroot()   # no DOCTYPE, no entities
    except (ParseError, OSError) as exc:
        _not_understood(path, exc)
        return deps
    for el in root.iter():
        if _msbuild_tag(el) != "package":
            continue
        name = (el.get("id") or "").strip()
        version = (el.get("version") or "").strip()
        if not name or not version:
            continue
        dep = Dependency(
            name=name,
            version=version,
            ecosystem="nuget",
            purl=_make_purl("nuget", name, version),
        )
        if (el.get("developmentDependency") or "").strip().lower() == "true":
            dep.scope = "excluded"
        deps.append(dep)
    logger.info("Found %d dependencies in %s", len(deps), path)
    return deps


def _fpga_purl(vendor: str, name: str, version: str) -> str:
    """purl for an FPGA IP core — vendor as namespace keeps same-named cores
    from different suppliers distinguishable. Version omitted when unknown."""
    base = f"pkg:generic/{quote(vendor, safe='')}/{quote(name, safe='')}"
    return f"{base}@{quote(version, safe='')}" if version else base


def _vlnv_to_dep(
    vlnv: str,
    seen: set[str],
    *,
    allow_missing_version: bool = False,
    note: str = "",
) -> Dependency | None:
    """Turn a VLNV string (``vendor:library:name:version``) into a Dependency.

    VLNV is the IP-XACT / IEEE-1685 identifier every FPGA IP core carries.
    Bus *interface* definitions (library ``interface``) are specifications,
    not delivered components, and multiple instantiations of the same core
    are one component — deduplicated over ``vendor:name:version``.

    ``allow_missing_version`` covers Libero's ``*`` wildcard: the core is
    reported with an EMPTY version (the audit then flags it honestly)
    instead of being dropped or guessed.
    """
    parts = vlnv.split(":")
    if len(parts) != 4:
        return None
    vendor, library, name, version = (p.strip() for p in parts)
    if version == "*":
        version = ""
    if not name or library.lower() == "interface":
        return None
    if not version and not allow_missing_version:
        return None
    key = f"{vendor}:{name}:{version}"
    if key in seen:
        return None
    seen.add(key)
    description = (
        f"FPGA IP core ({vendor}, library {library})" if vendor else "FPGA IP core"
    )
    if note:
        description = f"{description} — {note}"
    return Dependency(
        name=name,
        version=version,
        ecosystem="fpga-ip",
        supplier=vendor or None,
        purl=(_fpga_purl(vendor, name, version) if vendor
              else _make_purl("manual", name, version or "0")),
        description=description,
    )


def scan_vivado_hwh(path: Path) -> list[Dependency]:
    """Parse a Vivado hardware handoff (.hwh) — the full IP list of a design.

    The handoff carries one ``VLNV="vendor:library:name:version"`` attribute
    per instantiated IP core, so a single file yields the complete inventory
    of a block design including third-party cores.
    """
    deps: list[Dependency] = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError as exc:
        logger.warning("Failed to read %s: %s", path, exc)
        return deps

    seen: set[str] = set()
    for vlnv in re.findall(r'VLNV="([^"]+)"', text):
        dep = _vlnv_to_dep(vlnv, seen)
        if dep is not None:
            deps.append(dep)
    logger.info("Found %d FPGA IP cores in %s", len(deps), path)
    return deps


def scan_vivado_xci(path: Path) -> list[Dependency]:
    """Parse a single Vivado IP configuration file (.xci, IP-XACT XML).

    Consulted only when no handoff file exists — one ``.xci`` describes one
    IP core via its ``spirit:componentRef``.
    """
    deps: list[Dependency] = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError as exc:
        logger.warning("Failed to read %s: %s", path, exc)
        return deps

    seen: set[str] = set()
    for m in re.finditer(
        r'<spirit:componentRef\b[^>]*'
        r'spirit:vendor="([^"]*)"[^>]*'
        r'spirit:library="([^"]*)"[^>]*'
        r'spirit:name="([^"]*)"[^>]*'
        r'spirit:version="([^"]*)"',
        text,
    ):
        dep = _vlnv_to_dep(":".join(m.groups()), seen)
        if dep is not None:
            deps.append(dep)
    return deps


_LIBERO_NOTE = (
    "version not pinned in the project (Libero '*' wildcard) — resolved at "
    "generation time; declare the built version via jochwacht-deps.yaml"
)


def scan_fpga_tcl(path: Path) -> list[Dependency]:
    """Parse FPGA tool TCL files — Libero component scripts and Quartus
    Platform Designer ``*_hw.tcl`` definitions.

    Measured formats (real reference designs, 2026-08-27):

    - Libero (Microchip PolarFire):
      ``create_and_configure_core -core_vlnv {Actel:DirectCore:COREI2C:*}``
      — the version is a ``*`` wildcard; the core is reported with an empty
      version and an explanatory note, never with a guessed version.
    - Quartus (Intel/Altera): ``set_module_property NAME/VERSION/GROUP`` —
      one IP definition per ``*_hw.tcl`` file.
    """
    deps: list[Dependency] = []
    try:
        if path.stat().st_size > 5_000_000:
            return deps
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError as exc:
        logger.warning("Failed to read %s: %s", path, exc)
        return deps

    seen: set[str] = set()
    for vlnv in re.findall(r"-core_vlnv\s*\{([^}]+)\}", text):
        dep = _vlnv_to_dep(
            vlnv, seen, allow_missing_version=True, note=_LIBERO_NOTE,
        )
        if dep is not None:
            deps.append(dep)

    if not deps and path.name.endswith("_hw.tcl"):
        props = dict(re.findall(
            r'^\s*set_module_property\s+(\w+)\s+"?([^"\n]+?)"?\s*$', text, re.M,
        ))
        name = props.get("NAME", "")
        version = props.get("VERSION", "")
        if name and version:
            vendor = props.get("GROUP", "")
            deps.append(Dependency(
                name=name,
                version=version,
                ecosystem="fpga-ip",
                supplier=vendor or None,
                purl=_fpga_purl(vendor, name, version) if vendor
                else _make_purl("manual", name, version),
                description=props.get(
                    "DESCRIPTION", "FPGA IP core (Quartus Platform Designer)",
                ),
            ))

    if deps:
        logger.info("Found %d FPGA IP cores in %s", len(deps), path)
    return deps


def scan_libero_cxf(path: Path) -> list[Dependency]:
    """Parse a Libero component description (.cxf) from generated project data.

    Generation resolves the ``*`` version wildcard of the project scripts —
    the .cxf carries the actually-built VLNV as XML elements (measured on
    real PolarFire and SmartFusion2 projects; namespace actel.com/sweng/afi).
    First-party SmartDesigns carry EMPTY vendor/library/version elements
    first and are skipped — they are the user's own code, not supplied IP.
    """
    deps: list[Dependency] = []
    try:
        root = xmlsafe.parse(path).getroot()   # no DOCTYPE, no entities
    except (ParseError, OSError) as exc:
        _not_understood(path, exc)
        return deps

    fields: dict[str, str] = {}
    for child in root:
        local = child.tag.rsplit("}", 1)[-1]
        if local in ("name", "vendor", "library", "version") and local not in fields:
            fields[local] = (child.text or "").strip()

    name = fields.get("name", "")
    vendor = fields.get("vendor", "")
    library = fields.get("library", "")
    version = fields.get("version", "")
    if not (name and vendor and library and version):
        return deps

    deps.append(Dependency(
        name=name,
        version=version,
        ecosystem="fpga-ip",
        supplier=vendor,
        purl=_fpga_purl(vendor, name, version),
        description=(
            f"FPGA IP core ({vendor}, library {library}) — resolved from "
            f"generated component data"
        ),
    ))
    return deps


#: Directories never descended into when sweeping for FPGA tool output.
_FPGA_EXCLUDE_DIRS = {
    ".git", ".svn", ".hg", "node_modules", ".venv", "venv",
    "__pycache__", ".tox", ".jochwacht",
}


def _find_fpga_files(
    path: Path, *, max_depth: int = 8,
) -> tuple[list[Path], list[Path], list[Path], list[Path]]:
    """Locate FPGA tool output below *path* (bounded depth, VCS/venv pruned).

    FPGA tool output is named after the design and sits deep in the build
    tree (``src/bd/<design>/hw_handoff/``, ``script_support/components/``),
    so unlike the manifest scanners it is matched recursively by suffix.
    Returns ``(hwh, xci, tcl, cxf)`` — Vivado handoffs, Vivado IP configs,
    Libero/Quartus TCL candidates, and generated Libero component data.
    """
    hwh: list[Path] = []
    xci: list[Path] = []
    tcl: list[Path] = []
    cxf: list[Path] = []
    base_depth = len(path.resolve().parts)
    for root, dirnames, filenames in os.walk(path):
        root_path = Path(root)
        if len(root_path.resolve().parts) - base_depth >= max_depth:
            dirnames[:] = []
        else:
            dirnames[:] = [
                d for d in dirnames
                if d not in _FPGA_EXCLUDE_DIRS and not d.startswith(".")
            ]
        for filename in filenames:
            if filename.endswith(".hwh"):
                hwh.append(root_path / filename)
            elif filename.endswith(".xci"):
                xci.append(root_path / filename)
            elif filename.endswith(".tcl"):
                tcl.append(root_path / filename)
            elif filename.endswith(".cxf"):
                cxf.append(root_path / filename)
    return sorted(hwh), sorted(xci), sorted(tcl), sorted(cxf)


# ---------------------------------------------------------------------------
# Auto-detect scanner
# ---------------------------------------------------------------------------

_SCANNERS: dict[str, tuple[str, type[object] | None]] = {
    "conan.lock": ("conan_lock", None),
    "conanfile.txt": ("conanfile_txt", None),
    "conanfile.py": ("conanfile_py", None),
    "requirements.txt": ("requirements_txt", None),
    "pyproject.toml": ("pyproject_toml", None),
    "poetry.lock": ("poetry_lock", None),
    "uv.lock": ("uv_lock", None),
    "Pipfile.lock": ("pipfile_lock", None),
    "vcpkg.json": ("vcpkg_json", None),
    "CMakeLists.txt": ("cmake", None),
    file_names.DEPS: ("jochwacht_deps", None),
    "west.yml": ("west_manifest", None),
    # git submodules with their pinned commit (#471)
    ".gitmodules": ("gitmodules", None),
    "idf_component.yml": ("idf_manifest", None),
    "dependencies.lock": ("idf_lock", None),
    "platformio.ini": ("platformio_ini", None),
    "library.json": ("library_json", None),
    "library.properties": ("library_properties", None),
    "Cargo.lock": ("cargo_lock", None),
    "package-lock.json": ("package_lock_json", None),
    "yarn.lock": ("yarn_lock", None),
    "pnpm-lock.yaml": ("pnpm_lock_yaml", None),
    "gradle.lockfile": ("gradle_lockfile", None),
    "pom.xml": ("pom_xml", None),
    "go.mod": ("go", None),
    "go.sum": ("go_sum_orphan", None),
    "composer.lock": ("composer_lock", None),
    "composer.json": ("composer_json_orphan", None),
    "alire.lock": ("alire_lock", None),
    # NuGet / .NET:
    # the lockfile is the resolved truth, packages.config the classic
    # installed set, Directory.Build.props a solution-wide manifest.
    # *.csproj/*.fsproj/*.vbproj are matched by suffix in scan_directory.
    "packages.lock.json": ("packages_lock_json", None),
    "packages.config": ("packages_config", None),
    "Directory.Build.props": ("msbuild_project", None),
}

def _firmware(reader: str) -> Callable[..., list[Dependency]]:
    """A reader of :mod:`jochwacht_sbom.sbom.firmware_managers` (#473),
    imported on first use: that module imports this one."""
    def call(path: Path, **kwargs: object) -> list[Dependency]:
        from jochwacht_sbom.sbom import firmware_managers

        func: Callable[..., list[Dependency]] = getattr(firmware_managers, reader)
        return func(path, **kwargs)
    return call


_SCANNER_FUNCS = {
    "idf_manifest": _firmware("read_idf_manifest"),
    "idf_lock": _firmware("read_idf_lock"),
    "platformio_ini": _firmware("read_platformio_ini"),
    "library_json": _firmware("read_library_json"),
    "library_properties": _firmware("read_library_properties"),
    "conan_lock": scan_conan_lock,
    "conanfile_txt": scan_conanfile_txt,
    "conanfile_py": scan_conanfile_py,
    "requirements_txt": scan_requirements_txt,
    "pyproject_toml": scan_pyproject_toml,
    "poetry_lock": scan_poetry_lock,
    "uv_lock": scan_uv_lock,
    "pipfile_lock": scan_pipfile_lock,
    "vcpkg_json": scan_vcpkg_json,
    # "cmake" is handled specially in scan_directory (it needs the project
    # option/cache context) — deliberately not in this uniform-signature map.
    "jochwacht_deps": scan_jochwacht_deps,
    "west_manifest": scan_west_manifest,
    "gitmodules": scan_gitmodules,
    "cargo_lock": scan_cargo_lock,
    "package_lock_json": scan_package_lock_json,
    "yarn_lock": scan_yarn_lock,
    "pnpm_lock_yaml": scan_pnpm_lock_yaml,
    "gradle_lockfile": scan_gradle_lockfile,
    "pom_xml": scan_pom_xml,
    "go": scan_go,
    "go_sum_orphan": scan_go_sum_orphan,
    "composer_lock": scan_composer_lock,
    "composer_json_orphan": scan_composer_json_orphan,
    "packages_lock_json": scan_packages_lock_json,
    "packages_config": scan_packages_config,
    "msbuild_project": scan_msbuild_project,
    "alire_lock": scan_alire_lock,
}


def _read_with(
    reader: str,
    pattern: str,
    func: Callable[..., list[Dependency]],
    filepath: Path,
    **kwargs: object,
) -> list[Dependency]:
    """Call one reader on one file; a crash inside it is a defect of THIS tool.

    Readers handle unreadable input themselves (a warning, an empty list).
    Anything else that escapes — a ``KeyError`` on a shape we did not
    expect, an ``IndexError`` in our own logic — is recorded for the local
    diagnosis file (:mod:`jochwacht_sbom.diagnosis`) under the reader's key
    and the file PATTERN from our tables, and the scan continues with the
    next file. Never silent, never a traceback on the customer's screen,
    never the file's real name or path in the record.
    """
    try:
        return func(filepath, **kwargs)
    except Exception as exc:  # noqa: BLE001 — every reader defect, whatever its type
        record_failure(reader, pattern, exc)
        logger.debug("Reader %s crashed on %s", reader, filepath, exc_info=True)
        return []


#: Readers that evaluate PEP 508 environment markers.
_MARKER_AWARE = frozenset({"uv_lock", "poetry_lock", "requirements_txt"})


#: Largest lockfile or build file read by the tree walk. A
#: larger one is skipped and named, never read. The one limit of every
#: reader (core.file_limit).
MAX_LOCKFILE = MAX_BUILD_FILE


def _readable(file: Path, root: Path) -> bool:
    """Whether the walk may read *file*: inside *root* with links resolved,
    a regular file, at most MAX_LOCKFILE bytes. An oversized file is named."""
    if not _inside_root(file, root):
        if root is not None and file.is_symlink():
            try:
                rel = (file.parent.resolve().relative_to(root) / file.name).as_posix()
            except (OSError, ValueError):
                rel = file.name
            tree.note_link_outside(rel)
        return False
    try:
        st = file.stat()
    except OSError:
        return False
    if not stat_mod.S_ISREG(st.st_mode):
        return False
    if not tree.readable(file):             # named in the closing output (#327)
        return False
    if st.st_size > MAX_LOCKFILE or too_large(file):
        note_skipped(file)                  # named once, counted by the collector
        return False
    return True


def _inside_root(file: Path, root: Path | None) -> bool:
    """Whether *file*, links resolved, lies inside *root* (no root: yes).
    The tree walk must not read a lockfile that is a link out of the tree."""
    if root is None:
        return True
    try:
        return file.resolve().is_relative_to(root)
    except OSError:
        return False


def scan_directory(
    path: Path, *, fpga_recursive: bool = True,
    cmake_ctx: CMakeContext | None = None,
    cmake_extra_cache: Path | None = None,
    target_envs: list[TargetEnv] | None = None,
    read_files: list[Path] | None = None,
    root: Path | None = None,
    ignore_patterns: list[str] | None = None,
) -> list[Dependency]:
    """Auto-detect and scan all supported dependency files in a directory.

    Args:
        path: Directory to scan.
        fpga_recursive: Sweep subdirectories for FPGA tool output (Vivado
            names its files after the design and buries them in the build
            tree, so they are matched by suffix, not by fixed filename).
            :func:`scan_directory_recursive` disables this — its own walk
            visits every directory anyway.
        cmake_ctx: Project-wide CMake option/cache context. When
            omitted it is built from *path* — the recursive scanner passes a
            single context so a ``find_package`` in a sub-directory sees the
            ``option()`` defaults declared in the root ``CMakeLists.txt``.

    Returns:
        Combined list of all discovered dependencies (may contain duplicates).
    """
    all_deps: list[Dependency] = []
    if cmake_ctx is None and (path / "CMakeLists.txt").is_file():
        cmake_ctx = build_cmake_context(path, extra_cache=cmake_extra_cache)

    # Without a root the directory itself is the root.
    tree_root = root if root is not None else path.resolve()
    for filename, (scanner_key, _) in _SCANNERS.items():
        filepath = path / filename
        if scanner_key == "requirements_txt" and _file_ignored(
                filepath, tree_root, ignore_patterns):
            continue
        if filepath.is_file() and _readable(filepath, tree_root):
            logger.info("Detected %s", filepath)
            if read_files is not None:
                read_files.append(filepath)
            if scanner_key == "cmake":
                all_deps.extend(_read_with(
                    "cmake", filename, scan_cmake, filepath, cmake_ctx=cmake_ctx,
                ))
            elif scanner_key == "west_manifest":
                all_deps.extend(_read_with(
                    scanner_key, filename, scan_west_manifest, filepath, root=tree_root,
                ))
            elif scanner_key == "platformio_ini":
                # #532: an extra_configs file of a platformio.ini above it
                # is read with that one
                all_deps.extend(_read_with(
                    scanner_key, filename, _SCANNER_FUNCS[scanner_key], filepath,
                    root=tree_root,
                ))
            elif scanner_key == "idf_manifest":
                # a dependencies.lock above it wins (#473)
                all_deps.extend(_read_with(
                    scanner_key, filename, _SCANNER_FUNCS[scanner_key], filepath,
                    root=tree_root,
                ))
            elif scanner_key == "pom_xml":
                # #509: no parent pom above the scanned folder
                all_deps.extend(_read_with(
                    scanner_key, filename, _SCANNER_FUNCS[scanner_key], filepath,
                    root=tree_root,
                ))
            elif scanner_key == "requirements_txt":
                # -r stays inside the scanned folder (#300, #327)
                all_deps.extend(_read_with(
                    scanner_key, filename, scan_requirements_txt, filepath,
                    target_envs=target_envs, root=tree_root,
                ))
            elif scanner_key in _MARKER_AWARE:
                all_deps.extend(_read_with(
                    scanner_key, filename, _SCANNER_FUNCS[scanner_key], filepath,
                    target_envs=target_envs,
                ))
            else:
                all_deps.extend(_read_with(
                    scanner_key, filename, _SCANNER_FUNCS[scanner_key], filepath,
                ))
    # #474: a *.cmake module fetches too (pico-sdk tools/Findpicotool.cmake:
    # FetchContent_Populate); only its fetches are read, its find_package
    # calls are a Find module's searches, not the project's dependencies.
    for module in sorted(path.glob("*.cmake")):
        if module.is_file() and _readable(module, tree_root) \
                and not _file_ignored(module, tree_root, ignore_patterns):
            found = _read_with("cmake", module.name, scan_cmake_fetches, module)
            if found and read_files is not None:
                read_files.append(module)
            all_deps.extend(found)
    # An unpacked Debian or Alpine image (#370): its package database.
    all_deps.extend(_image_packages(path, read_files))
    # pip requirements files besides requirements.txt (#300, coordination
    # 04.12.2026), the role by the name: a file named as development
    # material gives excluded components when a production one stands beside.
    entries = [e for e in requirement_entry_files(path)
               if not _file_ignored(e, tree_root, ignore_patterns)]
    # #511: a constraints file pins versions, it installs nothing (pip -c);
    # named in the run, its packages not in the bill
    constraints = _constraints_files(path, entries)
    for entry in [e for e in entries if e in constraints]:
        tree.note_requirements_constraints(entry)
    entries = [e for e in entries if e not in constraints]
    if entries:
        family = [*entries, path / "requirements.txt"]
        if path.name == "requirements":
            family += [path.parent / "requirements.txt",
                       *requirement_entry_files(path.parent)]
        production = any(f.is_file() and not is_dev_requirements_file(f.name)
                         and not _file_ignored(f, tree_root, ignore_patterns)
                         for f in family)
        for entry in entries:
            if not _readable(entry, tree_root):
                continue
            logger.info("Detected %s", entry)
            if read_files is not None:
                read_files.append(entry)
            found = _read_with("requirements_txt", "requirements*.txt",
                               scan_requirements_txt, entry,
                               target_envs=target_envs, root=tree_root)
            if production and is_dev_requirements_file(entry.name):
                mark_dev_requirements(found, entry.name)
                tree.note_requirements_dev(entry)
            all_deps.extend(found)
    # MSBuild project files are named after the project — matched by suffix.
    for suffix in _MSBUILD_PROJECT_SUFFIXES:
        for project_file in sorted(path.glob(f"*{suffix}")):
            if project_file.is_file() and _readable(project_file, tree_root):
                logger.info("Detected %s", project_file)
                if read_files is not None:
                    read_files.append(project_file)
                all_deps.extend(_read_with(
                    "msbuild_project", f"*{suffix}", scan_msbuild_project, project_file,
                ))

    # #525: recipes and packages of image build systems, as declared
    from jochwacht_sbom.sbom import recipes

    for recipe in sorted(path.glob("*.bb")):
        if recipe.is_file() and _readable(recipe, tree_root):
            if read_files is not None:
                read_files.append(recipe)
            all_deps.extend(_read_with("bitbake_recipe", "*.bb",
                                       recipes.read_bitbake_recipe, recipe, root=tree_root))
    desc = path / "external.desc"
    if desc.is_file() and _readable(desc, tree_root):
        if read_files is not None:
            read_files.append(desc)
        all_deps.extend(_read_with("buildroot_external", "external.desc",
                                   recipes.read_buildroot_external, desc, root=tree_root))
    makefile = path / "Makefile"
    if makefile.is_file() and _readable(makefile, tree_root) \
            and recipes.is_openwrt_package_file(makefile):
        if read_files is not None:
            read_files.append(makefile)
        all_deps.extend(_read_with("openwrt_package", "Makefile",
                                   recipes.read_openwrt_package, makefile, root=tree_root))

    # FPGA IP cores: a Vivado handoff (.hwh) already lists every core of a
    # block design — per-IP .xci files are only consulted when no handoff
    # exists, otherwise every core would be counted twice. Libero/Quartus
    # TCL files are an independent toolchain and always scanned.
    if fpga_recursive:
        hwh_files, xci_files, tcl_files, cxf_files = _find_fpga_files(path)
    else:
        hwh_files = sorted(path.glob("*.hwh"))
        xci_files = sorted(path.glob("*.xci"))
        tcl_files = sorted(path.glob("*.tcl"))
        cxf_files = sorted(path.glob("*.cxf"))
    # The same gate as for lockfiles: inside the tree, regular, not oversized.
    hwh_files = [f for f in hwh_files if _readable(f, tree_root)]
    xci_files = [f for f in xci_files if _readable(f, tree_root)]
    tcl_files = [f for f in tcl_files if _readable(f, tree_root)]
    cxf_files = [f for f in cxf_files if _readable(f, tree_root)]
    for hwh_file in hwh_files:
        logger.info("Detected %s", hwh_file)
        all_deps.extend(_read_with("vivado_hwh", "*.hwh", scan_vivado_hwh, hwh_file))
    if not hwh_files:
        for xci_file in xci_files:
            logger.info("Detected %s", xci_file)
            all_deps.extend(_read_with("vivado_xci", "*.xci", scan_vivado_xci, xci_file))
    for tcl_file in tcl_files:
        all_deps.extend(_read_with("fpga_tcl", "*.tcl", scan_fpga_tcl, tcl_file))
    for cxf_file in cxf_files:
        all_deps.extend(_read_with("libero_cxf", "*.cxf", scan_libero_cxf, cxf_file))

    # Post-build enrichment: generated component data (.cxf) carries the
    # resolved version — it supersedes script-derived entries whose version
    # is unpinned (Libero '*' wildcard).
    versioned_fpga = {
        f"{(d.supplier or '').lower()}:{d.name.lower()}"
        for d in all_deps if d.ecosystem == "fpga-ip" and d.version
    }
    if versioned_fpga:
        all_deps = [
            d for d in all_deps
            if not (
                d.ecosystem == "fpga-ip" and not d.version
                and f"{(d.supplier or '').lower()}:{d.name.lower()}" in versioned_fpga
            )
        ]

    # Manual deps (jochwacht-deps.yaml) are authoritative — when a manual entry
    # exists for a component, drop auto-detected entries with the same name so
    # the richer metadata (supplier, license, purl) is kept.
    manual_names: set[str] = {
        dep.name for dep in all_deps if dep.ecosystem == "manual"
    }
    if manual_names:
        filtered: list[Dependency] = []
        for dep in all_deps:
            if dep.ecosystem != "manual" and dep.name in manual_names:
                logger.debug(
                    "Suppressing auto-detected %s (%s v%s) — manual entry exists",
                    dep.name, dep.ecosystem, dep.version,
                )
                continue
            filtered.append(dep)
        all_deps = filtered

    # Deduplicate by (name, version, ecosystem), the stronger role kept
    unique = merge_same(all_deps)

    logger.info("Total: %d unique dependencies in %s", len(unique), path)
    return unique


#: Directories never scanned for dependencies — build outputs and vendored
#: trees produce duplicate/phantom components (hidden dirs are skipped too).
DEFAULT_EXCLUDE_DIRS: frozenset[str] = frozenset({
    "node_modules", "__pycache__", "build", "cmake-build",
    "target", "vendor", "dist", "venv",
})

#: Project-local ignore file — one glob pattern per line, ``#`` comments.
#: Patterns match directory names and paths relative to the scan root
#: (e.g. ``staging``, ``firmware/generated``, ``*.bak``).
IGNORE_FILENAME = file_names.IGNORE


def load_ignore_patterns(root: Path) -> list[str]:
    """Read ``.jochwachtignore`` at *root* (empty list when absent).

    Falls back to the pre-rename ``.jochwachtignore``; the new spelling wins
    when both exist. Reading only the new name would quietly stop honouring
    an exclusion file the customer already has — the scan would get larger
    and nothing would say why.
    """
    # #471: a checked-out submodule is one component (from .gitmodules), its
    # own build files are not the project's: left out like an ignored folder.
    submodules = _submodule_patterns(root)
    ignore_file = file_names.find(root, IGNORE_FILENAME)
    if ignore_file is None:
        return submodules
    try:
        lines = ignore_file.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        logger.warning("Cannot read %s: %s", ignore_file, exc)
        return []
    patterns = [
        stripped.rstrip("/")
        for line in lines
        if (stripped := line.strip()) and not stripped.startswith("#")
    ]
    if patterns:
        logger.info("Loaded %d ignore patterns from %s", len(patterns), ignore_file)
    return patterns + submodules


def _submodule_patterns(root: Path) -> list[str]:
    """The submodule paths of *root*'s ``.gitmodules`` as literal patterns."""
    import glob

    from jochwacht_sbom.sbom.submodules import read_gitmodules

    gitmodules = root / ".gitmodules"
    if not gitmodules.is_file():
        return []
    try:
        return [glob.escape(sub) for sub, _ in read_gitmodules(gitmodules)]
    except (OSError, ValueError):
        return []


def _image_packages(path: Path, read_files: list[Path] | None) -> list[Dependency]:
    """The installed packages of an unpacked image at *path* (#370): dpkg
    and apk, links resolved inside the image (distro_packages.in_image)."""
    from jochwacht_sbom.sbom import distro_packages as dp

    out: list[Dependency] = []
    for rel, kind, reader in ((dp.DPKG_STATUS, "deb", dp.read_dpkg),
                              (dp.APK_INSTALLED, "apk", dp.read_apk)):
        found = dp.in_image(path, rel)
        if found is None:
            continue
        logger.info("Detected %s", found)
        if read_files is not None:
            read_files.append(found)
        try:
            packages, distro = reader(path)
        except (OSError, UnicodeError, ValueError) as exc:
            _not_understood(found, exc)
            continue
        if not packages:
            _not_understood(found, "no installed package in it")
            continue
        if not distro:
            _not_understood(path / "etc" / "os-release",
                            f"the image names no release: its {len(packages)} {kind} "
                            f"package(s) carry no distro= and cannot be checked")
        for pkg in packages:
            out.append(Dependency(
                name=pkg["name"], version=pkg["version"], ecosystem=kind,
                purl=pkg["purl"], scope="required", distro_source=pkg["source"],
                distro_version=pkg["version"],
                license=pkg.get("license") or None,
                license_origin=rel if pkg.get("license") else "",
            ))
        logger.info("Found %d %s packages in %s", len(packages), kind, found)
    return out


def _file_ignored(file: Path, root: Path, patterns: list[str] | None) -> bool:
    """Whether .jochwachtignore names *file* (its name or root-relative path)."""
    if not patterns:
        return False
    try:
        rel = file.resolve().relative_to(root).as_posix()
    except (OSError, ValueError):
        rel = file.name
    if _is_ignored(rel, file.name, patterns):
        logger.info("Skipping %s (.jochwachtignore)", rel)
        return True
    return False


def _is_ignored(rel_path: str, name: str, patterns: list[str]) -> bool:
    """Match a directory (name or root-relative path) against ignore globs."""
    import fnmatch

    return any(
        fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(rel_path, pat)
        for pat in patterns
    )


#: #519 (coordination 05.12.2026): ecosystems whose component is its purl,
#: not its name and version. A PlatformIO library comes from the registry,
#: a GitHub fork or an archive: meshtastic's ESP8266Audio and
#: earlephilhower's at one commit, LovyanGFX 1.2.35 from an archive and
#: from the registry, Marlin's SoftwareSerialM fork and the registry's are
#: two components each.
PURL_IDENTITY = frozenset({"platformio"})


def merge_same(all_deps: list[Dependency]) -> list[Dependency]:
    """One entry per (name, version, ecosystem), first found first; a later
    copy with a stronger role raises the kept one's role (#318)."""
    seen: dict[tuple[str, str, str], Dependency] = {}
    unique: list[Dependency] = []
    for dep in all_deps:
        # NuGet ids are case-insensitive: Newtonsoft.Json and newtonsoft.json
        # from two project files are ONE component.
        name_key = dep.name.lower() if dep.ecosystem == "nuget" else dep.name
        key = (name_key, dep.version, dep.ecosystem)
        if dep.ecosystem in PURL_IDENTITY and dep.purl:
            key = ("purl", dep.purl, dep.ecosystem)
        kept = seen.get(key)
        if kept is None:
            seen[key] = dep
            unique.append(dep)
            continue
        kept.aliases.extend(dep.aliases)
        if kept.source_kind == "manifest" and not dep.source_kind \
                and not kept.declared_range:
            # #474: what a build fetches (picotool from git, branch develop)
            # says more than a find_package search for the same name
            kept.source_kind, kept.declared_range = "", dep.declared_range
        if not kept.license and dep.license:          # #319: a copy that states it
            kept.license, kept.license_origin = dep.license, dep.license_origin
        if not kept.hashes and dep.hashes and "hash-file" in dep.properties:
            kept.properties.setdefault("hash-file", dep.properties["hash-file"])
        for alg, value in dep.hashes.items():
            kept.hashes.setdefault(alg, value)
        if not kept.file_hashes and dep.file_hashes:
            kept.file_hashes_unnamed = dep.file_hashes_unnamed
        kept.file_hashes = 0 if kept.hashes else max(kept.file_hashes, dep.file_hashes)
        if "npm-alias" in kept.properties:
            if "npm-alias" not in dep.properties:
                del kept.properties["npm-alias"]   # installed under its own name too
            else:
                kept.properties["npm-alias"] = ", ".join(sorted(set(kept.aliases)))
        if _SCOPE_RANK.get(dep.scope, 2) > _SCOPE_RANK.get(kept.scope, 2):
            # #318: shipped in one place, dev copy or test material in another
            # (uptime-kuma: buffer 6.0.3 under bl/ shipped, elsewhere dev) —
            # what ships in any place ships.
            kept.scope, kept.scope_reason = dep.scope, dep.scope_reason
            kept.markers, kept.marker_note = dep.markers, dep.marker_note
            kept.scope_raised = True
    return unique


#: The stronger role wins when one component is found twice: shipped
#: ("" counts as shipped, the default below) over optional over excluded.
_SCOPE_RANK = {"excluded": 0, "optional": 1, "required": 2, "": 2}


def _lock_identity(dep: Dependency) -> str:
    """What a constraint and a resolved entry must share to be one package:
    the name, or — where the purl is the identity (#519) — the purl without
    its version. Marlin: framework-arduinoststm32@~4.20600.231001 (the
    registry) and framework-arduinoststm32@https://…/Arduino_Core_STM32/…
    (a fork) are two; by name the registry one was dropped."""
    if dep.ecosystem in PURL_IDENTITY and dep.purl:
        base = dep.purl.split("?", 1)[0].split("#", 1)[0]
        return "purl:" + (base.rsplit("@", 1)[0] if "@" in base else base)
    return dep.name.lower().replace("_", "-")


def prefer_locked(deps: list[Dependency]) -> list[Dependency]:
    """Drop manifest-constraint entries shadowed by a resolved version.

    A pyproject ``pillow>=10.0`` next to a lockfile ``pillow 12.3.0`` must
    not become a second, phantom component with false-positive CVEs — the
    resolved version is the deployed truth, the constraint is only a floor.
    Manifest entries without any resolved counterpart are kept (a
    manifest-only project still gets its best-effort versions).
    """
    resolved_names = {_lock_identity(dep) for dep in deps if dep.source_kind != "manifest"}
    kept: list[Dependency] = []
    dropped = 0
    for dep in deps:
        if dep.source_kind == "manifest" and _lock_identity(dep) in resolved_names:
            dropped += 1
            continue
        kept.append(dep)
    if dropped:
        logger.info(
            "Dropped %d manifest-constraint entr%s shadowed by resolved versions",
            dropped, "y" if dropped == 1 else "ies",
        )
    return kept


#: Directory names whose contents are test/example material — the
#: components inside are real and stay listed, but scope "excluded"
#: keeps them out of the traffic light.
_TEST_SCOPE_DIRS = frozenset({
    "tests", "test", "test-apps", "examples", "example",
    "minimal-examples", "fixtures", "samples", "benchmarks", "docs",
    "contrib",
    # #499 (coordination 05.12.2026), whole names, below the project root:
    # docs material (excalidraw dev-docs, a Docusaurus site of 949 packages),
    # Jest's __tests__, Conan's test_package (exactly: no test_* family) and
    # playground as example material (vite)
    "doc", "dev-docs", "website", "__tests__", "test_package", "playground",
    # #512: cargo-fuzz's fuzz/ (ripgrep: libfuzzer-sys, arbitrary …) as test
    # material; exactly that name (okhttp's fuzzing/ is not in the rule)
    "fuzz",
    # #540 (coordination 05.12.2026): the repository's CI configuration
    # (superset's .github/actions/* submodules), with its own reason
    ".github",
})

#: #540: what a component below .github is
GITHUB_FOLDER_REASON = ("CI configuration of the repository (.github): run by the CI "
                        "service, not shipped")


def material_reason(folder: str) -> str:
    """The not-shipped reason a deciding *folder* carries of its own; ""
    for test, example and docs material, which the folder names itself."""
    return GITHUB_FOLDER_REASON if folder.rsplit("/", 1)[-1].lower() == ".github" else ""


def project_roots(path: Path) -> tuple[Path, ...]:
    """The scanned folder and, inside it, the manifest repository of every
    west workspace (``<topdir>/.west/config``: ``[manifest] path``, #487):
    the project's own folders, whose names say nothing about test material
    (zephyrproject-rtos/example-application)."""
    import configparser

    roots = [path]
    candidates = [path, *(c for c in tree.entries(path) if tree.is_dir(c))]
    for topdir in candidates:
        config = topdir / ".west" / "config"
        if not tree.is_file(config):
            continue
        parser = configparser.RawConfigParser(strict=False)
        try:
            parser.read_string(config.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, configparser.Error):
            continue
        manifest = parser.get("manifest", "path", fallback="").strip().strip("/")
        if manifest and tree.is_dir(topdir / manifest):
            roots.append(topdir / manifest)
    return tuple(roots)


def material_folder(where: Path, path: Path, roots: tuple[Path, ...]) -> str:
    """The folder that makes *where* test/example material, relative to the
    scanned *path* ("examples/foo"), or "" (#487). Only parts BELOW the
    nearest project root count: never the scanned folder itself, a folder
    above it (#430) or a west manifest repository. *where* is spelled as
    *path* is (both relative to the working folder, or both absolute): a
    relative *where* is not prefixed with *path* again — that made
    "coz/benchmarks" of a scan of "coz" (measured 05.12.2026)."""

    def inside(base: Path) -> tuple[str, ...] | None:
        for a, b in ((where, base), (where.resolve(), base.resolve())):
            try:
                return a.relative_to(b).parts
            except (OSError, ValueError):
                continue
        return None

    below = inside(path)
    if below is None:
        return ""
    nearest = min((parts for r in roots if (parts := inside(r)) is not None), key=len)
    skip = len(below) - len(nearest)
    for i, part in enumerate(below[skip:], skip):
        if is_test_material_part(part):
            return "/".join(below[:i + 1])
    return ""


def is_test_material_part(part: str) -> bool:
    """True when a path segment marks test/example/contrib material.

    Matches the exact names plus the common families — ``test-*`` (test-apps,
    test-server) and anything with ``example`` in it (minimal-examples-lowlevel).
    Such components are real and stay listed, but never gate the verdict and
    never cost the customer a review question.
    """
    p = part.lower()
    return p in _TEST_SCOPE_DIRS or p.startswith("test-") or "example" in p


def scan_directory_recursive(
    path: Path, *, max_depth: int = 5, cmake_extra_cache: Path | None = None,
    target_envs: list[TargetEnv] | None = None,
    read_files: list[Path] | None = None,
    skip_dirs: tuple[Path, ...] = (),
) -> list[Dependency]:
    """Recursively scan a directory tree for dependency files.

    Walks all subdirectories up to *max_depth* and calls :func:`scan_directory`
    for each.  Results are deduplicated by ``(name, version, ecosystem)``;
    manifest-constraint versions shadowed by a resolved version of the same
    package are dropped (:func:`prefer_locked`). Build-output directories
    (:data:`DEFAULT_EXCLUDE_DIRS`), hidden directories, and everything
    matched by a ``.jochwachtignore`` at *path* are skipped.

    This is used by the analyzer flow (``jochwacht init --scan``) to find
    lockfiles in mono-repos and nested sub-projects.

    Args:
        path: Root directory to scan.
        max_depth: Maximum directory depth to recurse into.
        skip_dirs: Directories neither scanned nor entered (the source of an
            in-tree Buildroot build: its own tooling is not the product).

    Returns:
        Combined, deduplicated list of all discovered dependencies.
    """
    all_deps: list[Dependency] = []
    seen_dirs: set[Path] = set()
    ignore_patterns = load_ignore_patterns(path)
    # One CMake context for the whole tree: option() defaults live in the root
    # CMakeLists.txt, a find_package deep in src/; a configured build's
    # CMakeCache.txt (in build/, _build/, …) is the source of truth.
    cmake_ctx = build_cmake_context(path, extra_cache=cmake_extra_cache)
    skipped = {d.resolve() for d in skip_dirs}
    roots = project_roots(path)

    def _walk(current: Path, depth: int) -> None:
        resolved = current.resolve()
        if resolved in seen_dirs or resolved in skipped:
            return
        seen_dirs.add(resolved)
        if not tree.enterable(current):
            return

        # A directory holding CMakeCache.txt is a build tree — its generated
        # CMakeLists/.cmake would inject phantom find_package hits. Its cache
        # is already folded into cmake_ctx; do not scan or descend into it.
        if tree.is_file(current / "CMakeCache.txt") and current != path:
            return

        # Scan this directory (FPGA sweep off — this walk visits every dir)
        found = scan_directory(
            current, fpga_recursive=False, cmake_ctx=cmake_ctx, root=tree_root,
            target_envs=target_envs, read_files=read_files,
            ignore_patterns=ignore_patterns,
        )
        # Test/example material travels, but marked: scope "excluded"
        # keeps it out of the traffic light while hiding nothing
        # — a
        # vulnerable flask 0.12.2 from tests/fixtures/ must never gate
        # the product verdict, and must never be silently dropped
        # either). Declarations keep their author's word untouched.
        # #487: the parts below the nearest project root only, and the
        # folder that decided it travels with the component
        folder = material_folder(current, path, roots)
        if folder:
            for dep in found:
                # #495: the folder decides, also over a scope the file
                # states: matomo tests/lib/screenshot-testing/package-lock.json
                # listed its 199 packages as shipped ("required"/"optional"
                # from the lockfile). What the file already excludes keeps
                # its own reason.
                if dep.scope != "excluded" and not dep.declared:
                    dep.scope = "excluded"
                    dep.scope_reason = dep.scope_reason or material_reason(folder)
                    dep.properties.setdefault("excluded-folder", folder)
        # A git submodule lives where .gitmodules points, not beside it:
        # pipenv's tests/test_artifacts/git/flask, okhttp's
        # src/test/resources/hpack-test-case stood as shipped (regression
        # run of 05.12.2026). Its own path goes through the one rule.
        for dep in found:
            sub = (dep.properties or {}).get("git-submodule-path")
            if sub and dep.scope != "excluded" and not dep.declared:
                sub_folder = material_folder(current / sub, path, roots)
                if sub_folder:
                    dep.scope = "excluded"
                    dep.scope_reason = dep.scope_reason or material_reason(sub_folder)
                    dep.properties.setdefault("excluded-folder", sub_folder)
        all_deps.extend(found)

        if depth >= max_depth:
            return

        # Recurse into subdirectories
        for entry in tree.entries(current):
            # A linked directory that resolves outside the tree is not
            # entered (the walk is the default since block 8), and asked
            # about without leaving it (#327: is_dir() raised on /run/...).
            if not _inside_root(entry, tree_root):
                # a folder link out is named; a file link only where a
                # reader would have read it (_readable) — an unpacked rootfs
                # holds dozens of absolute file links (bin/awk, etc/localtime)
                if entry.is_symlink() and tree.is_dir(entry):
                    try:
                        tree.note_link_outside(entry.relative_to(path).as_posix())
                    except ValueError:
                        tree.note_link_outside(entry.name)
                continue
            if not tree.is_dir(entry):
                continue
            # Skip hidden dirs, build-output dirs, VCS dirs, and ignores
            name = entry.name
            if name.startswith(".") or name in DEFAULT_EXCLUDE_DIRS:
                continue
            try:
                rel = entry.relative_to(path).as_posix()
            except ValueError:
                rel = name
            if _is_ignored(rel, name, ignore_patterns):
                logger.info("Skipping %s (.jochwachtignore)", rel)
                continue
            _walk(entry, depth + 1)

    tree_root = path.resolve()
    _walk(path, 0)

    # Manifest floors lose against resolved versions across the whole tree,
    # then deduplicate across all directories.
    all_deps = prefer_locked(all_deps)
    unique = merge_same(all_deps)

    # Every component carries a scope (Befund 81, nachgezogen aus der Suite).
    # Until now only test material was stamped ("excluded") and everything
    # else stayed empty — so in the payload, and therefore in the CUSTOMER'S
    # report, "part of the product" and "never judged" looked identical. The
    # report could not separate product from test material, which is exactly
    # the distinction the free check is supposed to deliver.
    #
    # "required" is the CONSERVATIVE default, not a measurement: a component
    # found in the build tree and not recognised as test material is treated
    # as part of the product — the claim the report already makes about it.
    for dep in unique:
        if not dep.scope:
            dep.scope = "required"

    logger.info(
        "Recursive scan: %d unique dependencies in %s (depth=%d)",
        len(unique), path, max_depth,
    )
    return unique
