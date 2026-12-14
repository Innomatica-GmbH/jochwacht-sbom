"""Dependency collection for the CRA Readiness Check.

Combines the two deterministic detection paths that already power jochwacht:

1. :func:`jochwacht.sbom.scanner.scan_directory_recursive` — lockfiles and
   manifests (16 formats, high confidence).
2. :func:`jochwacht.analyzer.pipeline.run_pipeline` — build-file analysis via
   the multi-tier pipeline, restricted to the deterministic tiers (2 = struct-
   ured parsers, 4 = regex; tier 1 CLI tools optional via ``with_tools``).

No LLM, no tree-sitter, no external tools by default — the collector must run
anywhere, instantly, with zero setup.
"""

from __future__ import annotations

import json
import logging
import os
import re
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from functools import lru_cache
from itertools import chain
from pathlib import Path
from typing import TYPE_CHECKING, Any

from jochwacht_sbom.analyzer.normalize import normalize_dep_name
from jochwacht_sbom.analyzer.pipeline import run_pipeline
from jochwacht_sbom.analyzer.scanner import _apply_cmake_conditions, collect_build_files
from jochwacht_sbom.core import tree
from jochwacht_sbom.core.exceptions import CheckCollectionError
from jochwacht_sbom.diagnosis import record_failure
from jochwacht_sbom.payload import CheckComponent, CheckStats
from jochwacht_sbom.sbom import cmake_build as builds
from jochwacht_sbom.sbom.classify import (
    _C_KEYWORDS,
    _looks_like_library,
    clean_dependency,
    is_invalid_name,
    strip_control_chars,
)
from jochwacht_sbom.sbom.cmake_build import in_build_wins, pipeline_build_state
from jochwacht_sbom.sbom.scanner import (
    COMPOSER_UNRESOLVED,
    GO_UNRESOLVED,
    PURL_IDENTITY,
    is_version_range,
    material_folder,
    material_reason,
    project_roots,
    scan_directory_recursive,
)

if TYPE_CHECKING:  # pragma: no cover - typing only
    from jochwacht_sbom.sbom.markers import TargetEnv

#: Lockfiles whose per-package value is no checksum of the package (#417):
#: go.sum's h1: is the Go directory hash (kept as jochwacht:go-h1); Yarn
#: Berry's checksum hashes yarn's own cache archive.
GO_SUM_NOTE = "go.sum"
#: #524: ESP-IDF's component_hash is a hash over the component's files
IDF_LOCK_NOTE = "dependencies.lock (ESP-IDF)"
YARN_BERRY_NOTE = "yarn.lock (Berry)"


def _yarn_berry(lock: Path) -> bool:
    """Whether a yarn.lock is Berry's (``__metadata:`` near the top)."""
    try:
        with lock.open("rb") as fh:
            return b"\n__metadata:" in b"\n" + fh.read(4096)
    except OSError:
        return False

#: Deterministic pipeline tiers that need no tooling on the host.
_DEFAULT_TIERS = frozenset({2, 4})
#: Tier 1 adds native CLI tools (cargo, go, npm, …) when present on the host.
_TOOL_TIER = 1

#: Confidence assigned to lockfile-derived components (structured parse).
_LOCKFILE_CONFIDENCE = 0.95
#: Confidence for manifest-constraint floors (">=" — version unconfirmed).
_MANIFEST_CONFIDENCE = 0.7
_LOCKFILE_TIER = 2

#: Build-script name-token ecosystems — the only place the skip list
#: may drop a name (npm/pypi homonyms like bcrypt/threads/numpy are
#: real packages).
_NAME_ONLY_ECOSYSTEMS = frozenset({
    "cmake", "meson", "make", "autotools", "configure", "generic",
})


def _own_identities(path: Path) -> frozenset[tuple[str, str]]:
    """``(name, ecosystem)`` the project declares for itself — the self
    filter compares exactly, within that ecosystem, never against the folder
    name and never fuzzily (sbom/project_identity.py, as in the suite)."""
    from jochwacht_sbom.sbom.project_identity import declared_project_identities

    return declared_project_identities(path)


def _is_parser_noise(name: str, version: str, ecosystem: str) -> bool:
    """DB-free parser-noise check (Befund 13, collector flavour).

    The collector has no knowledge DB — the SERVER does the authoritative
    suspect classification. So the collector only drops what is noise
    *regardless* of a DB: a C keyword (``int``), an empty name, or a single
    character (``n`` harvested from ``-ln``). An ambiguous capitalized word
    (``OpenSSL``, ``Packet``) is kept and sent — dropping it here would lose a
    real library, because unlike the suite there is no DB to vouch for it.
    """
    if version and version != "*":
        return False  # a resolved version is trust
    if ecosystem not in _NAME_ONLY_ECOSYSTEMS:
        return False
    clean = strip_control_chars(name)
    if not clean:
        return True
    if clean.lower() in _C_KEYWORDS:
        return True
    if _looks_like_library(clean):
        return False
    return len(clean) <= 1


def _identity(name: str) -> str:
    """Identity of a component for de-duplication: its OWN name, folded to
    lower case — never the fuzzy matching form.

    ``normalize_dep_name`` exists to MATCH names across spellings (a CMake
    ``GStreamer_video`` against a pkg-config ``gstreamer``), and it strips
    component suffixes like ``_core``, ``_client``, ``_base``. Used as a
    de-duplication key it silently merges packages that are not the same
    package: measured 15.09.2026 over six real trees, 9 components vanished
    from the bill without a trace — ``serde_core`` behind ``serde``,
    ``playwright-core`` behind ``playwright``, ``@sentry/node-core`` behind
    ``@sentry/node``, ``@docusaurus/utils-common`` behind
    ``@docusaurus/utils``. Each has its own version and its own CVE history.
    """
    return name.strip().lower()


def _buildroot_sources(path: Path, record_failure: Any) -> tuple[Path, ...]:
    """The Buildroot folders under *path* that are no product source (resolved).

    An in-tree build reads its packages from the build; the folder around it
    is Buildroot itself (kconfig's pkg-config probes for gtk+-2.0 and Qt5Core,
    utils/), not the product. suite-c measured six such phantom components on
    zc706 (Abweichung 3). The output folder of an O= build the same (F26):
    output/build holds the unpacked source of every package, which the build
    lists itself; read as projects it gave 68 components without version and
    25 minutes without output (Befund 37).
    """
    from jochwacht_sbom.buildroot_build import find_buildroot_builds
    from jochwacht_sbom.sbom.buildroot_show_info import buildroot_make_dir

    try:
        roots = find_buildroot_builds(path)
    except Exception as exc:  # noqa: BLE001 — a finder defect, recorded, not fatal
        record_failure("buildroot_build", "legal-info/buildroot.cdx.json", exc)
        return ()
    return tuple(
        r.resolve() for r in roots
        if ((r / ".config").is_file() and (r / "package").is_dir())
        or buildroot_make_dir(r) == r
    )


def _below_any(p: Path, roots: tuple[Path, ...]) -> bool:
    if not roots:
        return False
    rp = p.resolve()
    return any(rp == r or r in rp.parents for r in roots)


class _ReaderWarnings(logging.Handler):
    """The shared readers' logger warnings, kept for the customer's summary
    (sicherheit-2 SY1: in the suite they stand in the import; here they were
    lost)."""

    def __init__(self) -> None:
        super().__init__(level=logging.WARNING)
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage())


@contextmanager
def _reader_warnings(into: list[str]) -> Iterator[None]:
    handler = _ReaderWarnings()
    loggers = [logging.getLogger(f"jochwacht_sbom.sbom.{name}")
               for name in ("build_files", "build_files_yocto")]
    for log in loggers:
        log.addHandler(handler)
    try:
        yield
    finally:
        for log in loggers:
            log.removeHandler(handler)
        into.extend(handler.messages)


def _buildroot_own_version(root: Path) -> str:
    """Buildroot's own version from the header of the build's .config ("#
    Buildroot X Configuration"), "" when there is none inside the build. It is
    what generate-cyclonedx writes as the product version when the customer
    gives no --project-version (BR2_VERSION_FULL)."""
    from jochwacht_sbom.sbom.build_files import _config_version, within

    for cfg in (root / ".config", root / "output" / ".config"):
        if cfg.is_file() and within(cfg, root):
            version = _config_version(cfg)
            if version:
                return version
    return ""


def _buildroot_build_components(
    path: Path, record_failure: Any, warnings: list[str], read_roots: list[Path],
    products: list[tuple[str, str, str, str]], *, run_make: bool = False,
    incomplete: list[str] | None = None, progress: Callable[[str], None] | None = None,
) -> list[CheckComponent]:
    """The packages and images of every Buildroot build under *path*.

    Read by the shared core (sbom/build_files.py via buildroot_build); the
    licence by the shared rule of TR-03183-2 §6.1 (licenses.buildroot_license).
    *run_make*: a build without Buildroot's SBOM file is read through
    `make show-info` (F26). A build whose list lacks the kernel or the C
    library is named in *incomplete*. Nothing here leaves the house: the
    build evidence sits in fields that are excluded from the payload and
    from the upload.
    """
    from jochwacht_sbom.buildroot_build import (
        buildroot_license_texts,
        find_buildroot_builds,
        legal_info_of,
    )
    from jochwacht_sbom.sbom.build_files import BuildrootBuild, read_buildroot_build
    from jochwacht_sbom.sbom.kernel_libc import kernel_libc_warning, missing_kernel_libc
    from jochwacht_sbom.sbom.licenses import buildroot_license

    builds: list[BuildrootBuild] = []
    roots_read: list[Path] = []
    try:
        roots = find_buildroot_builds(path)
    except Exception as exc:  # noqa: BLE001 — a finder defect, recorded, not fatal
        record_failure("buildroot_build", "legal-info/buildroot.cdx.json", exc)
        return []
    for root in roots:
        where = Path(os.path.relpath(root, path)).as_posix()
        if progress is not None:
            progress(f"Reading the Buildroot build at {where}"
                     + (" (make show-info if needed)" if run_make else "") + " ...")
        # Per build (sicherheit-2 on a308e75): one broken build is recorded
        # and the healthy ones beside it stay in the bill.
        try:
            with _reader_warnings(warnings):
                build = read_buildroot_build(root, run_make=run_make)
                own = _buildroot_own_version(root) if build is not None else ""
        except Exception as exc:  # noqa: BLE001 — a reader defect, recorded, not fatal
            record_failure("buildroot_build", "legal-info/buildroot.cdx.json", exc)
            continue
        if build is None:
            continue
        warnings.extend(f"Buildroot build at {where}: {w}" for w in build.warnings)
        if not build.packages:
            # F26: a configured build whose list was not read (--no-make, make
            # missing or failing) replaces nothing: legal-info/manifest.csv of
            # make legal-info is still read (path 3). Without it the bill is
            # incomplete, and the closing line says so.
            if incomplete is not None and not any(
                    (root / sub / "manifest.csv").is_file()
                    for sub in ("legal-info", "output/legal-info")):
                incomplete.append(f"Buildroot build at {where}: its package list was not "
                                  "read (see the build directory lines above)")
            continue
        builds.append(build)
        roots_read.append(root)
        read_roots.append(root.resolve())
        # F26: without the kernel or the C library the list is incomplete
        missing = missing_kernel_libc({p.package.name for p in build.delivered_packages()})
        if missing:
            lack = kernel_libc_warning(f"Buildroot build at {where}", missing)
            warnings.append(lack)
            if incomplete is not None:
                incomplete.append(lack)
        products.append((build.product_name, build.product_version, "buildroot", own))
    from jochwacht_sbom.sbom.classify import _purl_needs_cleaning, strip_control_chars

    # Buildroot's SBOM is foreign text: control, format and separator characters leave name,
    # version, purl, CPE and licence before anything else sees them (the same rule as
    # clean_dependency on the other paths). A purl that needs cleaning is dropped, never repaired.
    clean = strip_control_chars

    def clean_patch(patch: Any) -> dict[str, Any]:
        return {k: clean(v) if isinstance(v, str) else v for k, v in dict(patch).items()}

    out: list[CheckComponent] = []
    for build, built_at in zip(builds, roots_read, strict=True):
        legal_info = legal_info_of(built_at)
        # where the package list was read: the SBOM file or make show-info
        read_from = f"buildroot:{build.sources[0]}" if build.sources else "buildroot"
        for pb in build.packages:
            pkg = pb.package
            # TR-03183-2 §6.1 by Buildroot's manual (suite-c, coordination
            # 14.11.2026): an SPDX value, else the build's words as free text;
            # the parenthesised parts of Buildroot's licence are the scope.
            folder = (f"{'host-licenses' if pkg.host_reason else 'licenses'}/"
                      f"{pkg.name}-{pkg.version}" if pkg.version else "")
            said = buildroot_license(pkg.licenses,
                                     texts=buildroot_license_texts(legal_info, folder))
            licence = clean(said.value) if said is not None else ""
            origin = read_from
            if said is not None and said.evidence:
                origin = f"{origin}; {clean(said.evidence)}"
            out.append(CheckComponent(
                name=clean(pkg.name), version=clean(pkg.version), ecosystem="buildroot",
                local_purl="" if _purl_needs_cleaning(pkg.purl) else pkg.purl,
                source_type="build-output",
                tier=_LOCKFILE_TIER, confidence=_LOCKFILE_CONFIDENCE,
                scope="excluded" if pkg.host_reason else "",
                scope_reason=pb.scope_reason,
                local_license=licence,
                local_license_origin=origin if licence else "",
                local_license_is_text=bool(said and said.is_text),
                local_license_by_part=bool(said and said.by_part),
                local_license_scope=clean(said.scope) if said is not None else "",
                local_cpe=clean(pkg.cpe), patches=[clean_patch(p) for p in pkg.patches],
                delivered_files=list(pb.files), not_evidenced=pb.not_evidenced,
                creator_url=pb.creator.url if pb.creator else "",
                creator_origin=pb.creator.origin if pb.creator else "",
                creator_gap=pb.creator_gap,
            ))
        for image in build.images:
            out.append(CheckComponent(
                name=clean(Path(image.path).name), ecosystem="buildroot",
                source_type="build-output", tier=_LOCKFILE_TIER,
                confidence=_LOCKFILE_CONFIDENCE, delivered_image=image,
            ))
    return out


def _build_part(entry: Path) -> str:
    """Which build a directory link stands in, if it holds what a reader
    needs: Yocto's TMPDIR, deploy/, deploy/images/ or a machine folder;
    Buildroot's output/ or legal-info/. "" otherwise. Only names and
    existence are looked at, nothing outside is read."""
    parent = entry.parent
    name = entry.name
    if name == "tmp" and (entry / "deploy").is_dir():
        return "Yocto"
    if name == "deploy" and ((parent / "pkgdata").is_dir() or (entry / "images").is_dir()):
        return "Yocto"
    if name == "images" and parent.name == "deploy":
        return "Yocto"
    if parent.name == "images" and parent.parent.name == "deploy":
        return "Yocto"
    if name == "output" and (entry / "legal-info").is_dir():
        return "Buildroot"
    if name == "legal-info" and ((entry / "buildroot.cdx.json").is_file()
                                 or (entry / "manifest.csv").is_file()):
        return "Buildroot"
    return ""


def _maven_not_shipped(scope: str) -> str:
    """The reason a Maven scope ships nothing (#505), "" when it ships."""
    from jochwacht_sbom.sbom.scanner import MAVEN_NOT_SHIPPED, MAVEN_PLUGIN_REASON

    return MAVEN_PLUGIN_REASON if scope == "plugin" else MAVEN_NOT_SHIPPED.get(scope, "")


#: #513: what the bill says of an entry of a Gradle version catalog.
GRADLE_CATALOG_REASON = ("Gradle version catalog: declared, its use in the build "
                         "scripts not read")


def _requirements_read(root: Path) -> list[str]:
    """#300: each pip requirements file read, relative, with its number."""
    out: list[str] = []
    for where, count, dev in tree.requirements_files():
        try:
            shown = where.resolve().relative_to(root.resolve()).as_posix()
        except (OSError, ValueError):
            shown = where.name
        role = ", development material: excluded" if dev else ""
        out.append(strip_control_chars(f"{shown} ({count}{role})"))
    for where in tree.requirements_constraints():          # #511
        try:
            shown = where.resolve().relative_to(root.resolve()).as_posix()
        except (OSError, ValueError):
            shown = where.name
        out.append(strip_control_chars(f"{shown} (constraints file, not read)"))
    return out


def _pio_extra_missing(root: Path) -> list[str]:
    """#542: each extra_configs pattern without a file, relative."""
    out: list[str] = []
    for where, pattern in tree.pio_extra_missing():
        try:
            shown = where.resolve().relative_to(root.resolve()).as_posix()
        except (OSError, ValueError):
            shown = where.name
        out.append(strip_control_chars(f"{shown}: {pattern}"))
    return out


def _lock_unscoped(root: Path) -> list[str]:
    """#491: each lockfile whose development packages are not told apart."""
    out: list[str] = []
    for where, why in tree.lock_unscoped():
        try:
            shown = where.resolve().relative_to(root.resolve()).as_posix()
        except (OSError, ValueError):
            shown = where.name
        out.append(strip_control_chars(f"{shown} ({why})"))
    return out


def _requirements_incomplete(root: Path) -> list[str]:
    """#301: each requirement line pip refuses, as ``file: line``."""
    out: list[str] = []
    for where, line in tree.requirements_incomplete():
        try:
            shown = where.resolve().relative_to(root.resolve()).as_posix()
        except (OSError, ValueError):
            shown = where.name
        out.append(strip_control_chars(f"{shown}: {line}"[:200]))
    return out


def _parts_inside(file: Path, root: Path) -> tuple[str, ...]:
    """The folders and name of *file* below the scanned *root* (#430); a
    file outside it (never expected) gives its name only."""
    for base in (root, root.resolve()):
        try:
            return file.relative_to(base).parts
        except ValueError:
            continue
    try:
        return file.resolve().relative_to(root.resolve()).parts
    except (OSError, ValueError):
        return (file.name,)


def is_placeholder(version: str) -> bool:
    """#301 (kunde3, dcm4che): ``${project.version}`` is a property a reader
    could not resolve, no version. No version of any ecosystem holds a $."""
    return "$" in version


def _drop_placeholder(dep: Any) -> None:
    """The unresolved property moves to the declared range; the version and
    the version of the purl go."""
    if not is_placeholder(dep.version or ""):
        return
    dep.declared_range = dep.version.strip()
    dep.version = ""
    purl = dep.purl or ""
    if "@" in purl:
        # pkg:maven/g/a@${x}?type=jar -> pkg:maven/g/a?type=jar
        head, tail = purl.split("@", 1)
        cut = min((i for i in (tail.find("?"), tail.find("#")) if i >= 0), default=len(tail))
        dep.purl = head + tail[cut:]


def _not_understood_files(root: Path) -> list[str]:
    """#300: the files no reader understood, relative, with the reason, control characters
    removed; #711: the folders too deep."""
    out: list[str] = []
    for where, why in tree.not_understood():
        try:
            shown = where.relative_to(root).as_posix()
        except ValueError:
            shown = where.name
        out.append(strip_control_chars(f"{shown} ({why})" if why else shown))
    return out + [strip_control_chars(f"{d}/ (deeper than {tree.MAX_DEPTH} levels, not read)")
                  for d in tree.too_deep()]


def _root_package_json(path: Path) -> list[str]:
    """[name, version, licence] of the scanned folder's own package.json
    (#319: the root of the bill is the project, not the folder's name); [] when
    there is none, it is no regular file in the folder, or it names nothing."""
    from jochwacht_sbom.core.file_limit import too_large
    from jochwacht_sbom.sbom.scanner import npm_license

    file = path / "package.json"
    if not tree.is_file(file) or file.is_symlink() or not tree.inside(file, path) \
            or too_large(file) or not tree.readable(file):
        return []
    try:
        data = json.loads(file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(data, dict) or not isinstance(data.get("name"), str):
        return []
    version = data.get("version") if isinstance(data.get("version"), str) else ""
    return [strip_control_chars(data["name"]).strip(), strip_control_chars(version).strip(),
            strip_control_chars(npm_license(data.get("license")))]


def _build_links_outside(path: Path, *, max_depth: int) -> list[str]:
    """Build parts under *path* that are links out of it (sicherheit-2 on 31735f7, Y1): the
    finders do not follow them; named here, never read. The walk is find_build_output's."""
    root = path.resolve()
    found: list[str] = []

    def walk(current: Path, depth: int) -> None:
        if depth > max_depth:
            return
        for entry in tree.entries(current):
            if entry.name.startswith(".") or entry.name in ("sources", "host-sources"):
                continue
            if entry.is_symlink():
                # Only what the link names, never its content: a stat of the
                # target's build marker, and no error ends the run (#327).
                try:
                    kind = _build_part(entry) if tree.is_dir(entry) else ""
                except OSError:
                    kind = ""
                if kind and not _below_any(entry, (root,)):
                    rel = entry.relative_to(path).as_posix()
                    found.append(f"{kind} build part {rel} points outside the scanned "
                                 "folder; not read")
                continue
            if tree.is_dir(entry) and entry.name != "legal-info":
                walk(entry, depth + 1)

    walk(path, 0)
    return found


#: The words of a Yocto build whose image's packages are unknown; the CLI
#: keys its empty-bill text on them (sicherheit-2 H2).
YOCTO_SCOPE_UNKNOWN = "the scope of delivery is unknown"


def _yocto_build_components(
    path: Path, record_failure: Any, warnings: list[str], read_roots: list[Path],
    products: list[tuple[str, str, str, str]], *, incomplete: list[str] | None = None,
) -> list[CheckComponent]:
    """The packages and images of every Yocto build under *path*.

    suite-d's finder (yocto_build.py) and the shared core
    (sbom/build_files_yocto.py) read the build with the image manifest's
    names; this writes them onto CheckComponent like the Buildroot packages.
    The build evidence sits in fields excluded from the payload. The licence
    is the one the core reads from pkgdata (LICENSE:<pkg> before LICENSE),
    already in the order of TR-03183-2 §6.1, with where it was read
    (yocto-lizenz-pkgdata, coordination 14.11.2026).
    """
    from jochwacht_sbom.sbom.classify import strip_control_chars as clean
    from jochwacht_sbom.sbom.kernel_libc import kernel_libc_warning, missing_kernel_libc
    from jochwacht_sbom.sbom.scanner import Dependency
    from jochwacht_sbom.sbom.yocto_recipe_purls import apply_recipe_purls
    from jochwacht_sbom.yocto_build import read_yocto_builds

    gaps: list[tuple[Path, str]] = []
    try:
        with _reader_warnings(warnings):
            reads = read_yocto_builds(path, gaps)
    except Exception as exc:  # noqa: BLE001 — a reader defect, recorded, not fatal
        record_failure("yocto_build", "deploy/images/*.manifest", exc)
        return []
    for tmp, reason in gaps:
        # A state of the customer's build, named as such (coordination,
        # 14.11.2026): which manifest is the image's is unknown, so no
        # package of it is claimed, and no other manifest decides.
        where = Path(os.path.relpath(tmp, path)).as_posix()
        warnings.append(f"Yocto build at {where}: {YOCTO_SCOPE_UNKNOWN} "
                        f"({reason}); no package of this build is in the bill, "
                        "the bill of materials is INCOMPLETE")
    out: list[CheckComponent] = []
    for read in reads:
        build = read.build
        read_roots.append(read.tmp_dir.resolve())
        where = os.path.relpath(read.tmp_dir, path)
        # #403: the purl names the recipe the package was built from (pkgdata), as in the suite
        origin = [Dependency(name=n, version=v, ecosystem="yocto") for n, v in read.packages]
        warnings.extend(f"Yocto build at {Path(where).as_posix()}: {w}"
                        for w in [*build.warnings, *apply_recipe_purls(origin, read.tmp_dir)])
        products.append((build.product_name, build.product_version, "yocto", ""))
        # F26: without the kernel or the C library the image's list is incomplete
        missing = missing_kernel_libc(
            {n for (n, _v), e in zip(read.packages, build.entries, strict=True)
             if not e.excluded})
        if missing:
            lack = kernel_libc_warning(f"Yocto build at {Path(where).as_posix()}", missing)
            warnings.append(lack)
            if incomplete is not None:
                incomplete.append(lack)
        for (raw_name, raw_version), entry, dep in zip(read.packages, build.entries, origin,
                                                       strict=True):
            name, version = clean(raw_name), clean(raw_version)
            out.append(CheckComponent(
                name=name, version=version, ecosystem="yocto",
                local_purl=clean(dep.purl or ""), source_type="build-output",
                tier=_LOCKFILE_TIER, confidence=_LOCKFILE_CONFIDENCE,
                scope="excluded" if entry.excluded else "",
                scope_reason=build.scope_reason if entry.excluded else "",
                local_license=clean(entry.license),
                local_license_origin=clean(entry.license_origin) if entry.license else "",
                local_license_is_text=entry.license_is_text,
                delivered_files=list(entry.files), not_evidenced=entry.not_evidenced,
                creator_url=entry.creator.url if entry.creator else "",
                creator_origin=entry.creator.origin if entry.creator else "",
                creator_gap=entry.creator_gap,
            ))
        for image in build.images:
            out.append(CheckComponent(
                name=clean(Path(image.path).name), ecosystem="yocto",
                source_type="build-output", tier=_LOCKFILE_TIER,
                confidence=_LOCKFILE_CONFIDENCE, delivered_image=image,
            ))
    return out


def _scan_build_output(
    path: Path, *, max_depth: int, replaced_roots: tuple[Path, ...],
    warnings: list[str] | None = None,
) -> tuple[list[Any], list[str]]:
    """sbom.buildoutput.scan_build_output, except that an image manifest or a
    legal-info/manifest.csv inside a build that was read is replaced by that
    build: by PATH, so another tree's rows stay (sicherheit-2 SB1; 0.19 had
    them). The replaced file is still named in the sources."""
    import csv

    from jochwacht_sbom.sbom.buildoutput import (
        find_build_output,
        parse_buildroot_manifest_csv,
        parse_yocto_manifest_file,
        stated_image_manifests,
    )
    from jochwacht_sbom.sbom.yocto_recipe_purls import apply_recipe_purls

    root = path.resolve()
    found_manifests, legal_dirs = find_build_output(path, max_depth=max_depth)
    # Decision (b), coordination 13.11.2026: only the stated image's own
    # manifest; the bill never names another image's content as the product.
    # The notes name folders and image names: local warnings only, never in
    # the sources (which the upload carries).
    manifests, notes = stated_image_manifests(found_manifests)
    if warnings is not None:
        warnings.extend(notes)
    deps: list[Any] = []
    sources: list[str] = []
    for mf in manifests:
        try:
            found = parse_yocto_manifest_file(mf)
        except (OSError, UnicodeDecodeError) as exc:
            sources.append(f"skipped yocto image manifest {mf.name}: {type(exc).__name__}")
            continue
        if not found:
            continue
        if _below_any(mf, replaced_roots):
            sources.append(f"yocto image manifest {mf.name} ({len(found)} packages, "
                           "replaced by the build)")
            continue
        deps.extend(found)
        sources.append(f"yocto image manifest {mf.name} ({len(found)} packages)")
    for dep in deps:   # #403: the recipe from pkgdata, as the suite; never the package's name
        dep.purl = None
    (warnings if warnings is not None else []).extend(apply_recipe_purls(deps, path))
    for legal in legal_dirs:
        csv_file = legal / "manifest.csv"
        if not csv_file.is_file() or not _below_any(csv_file, (root,)):
            continue
        try:
            found = parse_buildroot_manifest_csv(csv_file)
        except (OSError, UnicodeDecodeError, csv.Error) as exc:
            sources.append(f"skipped buildroot legal-info manifest.csv: {type(exc).__name__}")
            continue
        if not found:
            continue
        if _below_any(csv_file, replaced_roots):
            sources.append(f"buildroot legal-info manifest.csv ({len(found)} packages, "
                           "replaced by the build)")
            continue
        deps.extend(found)
        sources.append(f"buildroot legal-info manifest.csv ({len(found)} packages)")
    return deps, sources


@lru_cache(maxsize=1)
def _library_targets() -> tuple[tuple[frozenset[str], frozenset[str]], ...]:
    """(names, targets) of sbom/data/library_targets.yaml (#486), lower case."""
    import yaml

    doc = yaml.safe_load((Path(__file__).parent / "sbom" / "data" /
                          "library_targets.yaml").read_text(encoding="utf-8")) or {}
    return tuple((frozenset(n.lower() for n in lib["names"]),
                  frozenset(t.lower() for t in lib["targets"]))
                 for lib in doc.get("libraries", []))


def _fold_library_targets(comps: list[CheckComponent]) -> list[CheckComponent]:
    """#486: a linked name that is a target of a library in the bill
    (mbedcrypto, mbedx509 of a fetched mbedtls) is that library, not a
    component of its own; it travels on it as library-targets. Without the
    library in the bill the name stays."""
    out = list(comps)
    for names, targets in _library_targets():
        library = next((c for c in out if c.name.lower() in names
                        and (c.version or c.declared_range)), None)
        if library is None:
            continue
        folded = [c for c in out if c is not library and c.name.lower() in targets
                  and not c.version and not c.declared_range]
        if not folded:
            continue
        library.properties = dict(library.properties or {})
        library.properties["library-targets"] = ", ".join(sorted(c.name for c in folded))
        out = [c for c in out if all(c is not f for f in folded)]
    return out


def collect_components(
    path: Path,
    *,
    with_tools: bool = False,
    max_depth: int = tree.MAX_DEPTH,
    include_declared_metadata: bool = True,
    target_envs: list[TargetEnv] | None = None,
    build_cache: Path | None = None,   # #700: CMakeCache.txt of --build-dir
    build_dir: Path | None = None,     # #701: --build-dir itself (a Meson build)
    run_make: bool = False,            # F26: `make show-info` in a Buildroot build
    progress: Callable[[str], None] | None = None,
) -> tuple[list[CheckComponent], CheckStats]:
    """Collect deduplicated dependency metadata from a project directory.

    Args:
        path: Project root to scan.
        with_tools: Also run tier 1 (native CLI tools) of the pipeline.
        max_depth: Maximum directory depth for both detection paths.
        run_make: Read a Buildroot build without its SBOM file through
            `make show-info` (it executes the build's makefiles: the CLI on
            the customer's own folder, never for foreign build folders).
        progress: Told each phase as it starts, for the customer's screen.

    Returns:
        Tuple of (components sorted by insertion source, scan statistics).

    Raises:
        CheckCollectionError: If ``path`` is not a readable directory.
    """
    if not path.is_dir():
        msg = f"Not a directory: {path}"
        raise CheckCollectionError(msg)
    from jochwacht_sbom.core import file_limit

    file_limit.reset_skipped()           # this run's oversized files, each once
    tree.reset_unreadable()              # and those without permission (#327)
    tree.reset_pruned()

    # Path 1: lockfiles / manifests — these win on conflict (they carry pinned versions), so they
    # are inserted first. Manifest-constraint floors already lost against resolved versions inside
    # scan_directory_recursive (prefer_locked); the survivors are labelled honestly — a ">=" floor
    # is not a lockfile fact. Identity of a component is (name, version, ecosystem) — never the
    # name alone: npm regularly nests two versions of one package, and the older nested one is
    # often the vulnerable one (order collector-mehrfachversionen). The project's own name (its
    # directory) is not a third-party component; neither is an unexpanded CMake variable. Self-
    # reference identity from the same source as the suite: the project name in jochwacht.yaml
    # when present, else the directory name (the suite filters self-refs by its --project/config
    # name; a measurement in a differently-named copy dir must not diverge).
    from jochwacht_sbom.sbom.project_identity import is_own
    from jochwacht_sbom.sbom.skiplist import is_skipped

    def _phase(line: str) -> None:
        if progress is not None:
            progress(line)

    _phase("Looking for build folders ...")
    # F26: the inside of a Buildroot build is no project and is read from
    # the build's own list; no walk below enters it
    from jochwacht_sbom.buildroot_build import build_internals

    tree.prune(build_internals(path))
    own = _own_identities(path)
    own_dropped: set[str] = set()
    br_sources = _buildroot_sources(path, record_failure)
    # F26: the output/ of an in-tree Buildroot build is no project; the build
    # is the folder above it (with .config), said at the end
    from jochwacht_sbom.sbom.buildroot_show_info import tree_above

    incomplete: list[str] = []
    above = tree_above(path)
    if above is not None:
        br_sources = (*br_sources, path.resolve())
        incomplete.append(f"this folder is the output/ of the Buildroot build in {above}: "
                          "run the tool in that folder, the one with .config")
    _phase("Reading lockfiles and manifests ..."
           + (f" (Buildroot folders left out: {len(br_sources)})" if br_sources else ""))

    # One CMake context for both paths: tool + program-module
    # classification must match scan_cmake / the suite reconciler exactly.
    from jochwacht_sbom.sbom.classify import is_build_tool
    from jochwacht_sbom.sbom.cmake_conditions import build_cmake_context

    cmake_ctx = build_cmake_context(path, extra_cache=build_cache)

    def _is_tooling(name: str) -> bool:
        return is_build_tool(name) or name in cmake_ctx.program_modules

    def _not_component(name: str, ecosystem: str) -> bool:
        if is_invalid_name(name):
            return True
        if is_own(name, ecosystem or "", own):
            own_dropped.add(name)       # named in the output, never silent
            return True
        return False

    merged: dict[tuple[str, str], CheckComponent] = {}
    # Conditional ALTERNATIVES travel MARKED, not dropped: the
    # report can then say "your project can be built with OpenSSL or LibreSSL
    # — configure once". They are never counted as components, never gating.
    conditional_comps: list[CheckComponent] = []
    conditional_seen: set[str] = set()      # normalised names, for path 2
    conditional_keys: set[str] = set()      # what one alternative is

    def _add_conditional(name: str, version: str, ecosystem: str,
                         condition: str, tier: int,
                         properties: dict[str, str] | None = None,
                         purl: str = "", declared_range: str = "",
                         conditions: list[str] | None = None) -> None:
        # #520: a purl tells components apart; the normalised name alone
        # made esp-box-3 one with esp-box (a version suffix is cut off)
        ckey = purl or normalize_dep_name(name)
        if ckey in conditional_keys:
            return
        conditional_keys.add(ckey)
        conditional_seen.add(normalize_dep_name(name))
        conditional_comps.append(CheckComponent(
            name=name, version=version, ecosystem=ecosystem,
            local_purl=purl, declared_range=declared_range,
            conditions=list(conditions or []),
            source_type="conditional", tier=tier, confidence=0.0,
            # CycloneDX "optional" heisst genau das: kann im Produkt sein,
            # muss aber nicht (Befund 81 Nachtrag). Der leere Scope war die
            # Form der SUITE, wo der Kunde die Frage im Assistenten
            # beantwortet — im Gratis-Check gibt es diesen Dialog nicht, also
            # muss das Werkzeug selbst etwas Ehrliches sagen. "required" waere
            # eine Behauptung ohne Beleg, "excluded" ebenso.
            condition=condition, scope="optional",
            # #497: what the scanner says of it (vcpkg-feature) stays
            properties=dict(properties or {}),
        ))

    go_versions_unresolved = False
    go_notes: list[str] = []   # why go list gave no linked set (offline, G-NET)
    go_tool_missing = False    # a go.mod read without toolchain and vendor/ (#368)
    go_needed = ""             # #498: go.mod asks for a newer Go than installed
    npm_aliases = scope_raised = 0  # #318, counted for the output
    composer_lock_missing = False    # #372
    # Files the lockfile/manifest path read (west.yml, uv.lock, …): they
    # count as build files too — a read west.yml is a build system found,
    # even when no component of it survives the filters.
    manifest_files: list[Path] = []
    # #961: the folders the files naming a component lie in
    found_in: dict[tuple[str, str], set[str]] = {}
    from jochwacht_sbom.embedded import copied_components

    for dep in chain(scan_directory_recursive(
        path, max_depth=max_depth, target_envs=target_envs, cmake_extra_cache=build_cache,
        read_files=manifest_files, skip_dirs=br_sources,
    ), copied_components(path, max_depth=max_depth)):   # #476: copied libraries
        # Control-char hygiene FIRST (Befund 15 — a scanner once read colored
        # tool output), so the dedup key and the uploaded payload are clean.
        clean_dependency(dep)
        if not dep.declared:
            _drop_placeholder(dep)   # #301: ${…} is no version
        # Go went to go.sum (all versions) instead of the linked set — carry
        # the note into the payload so the server records it (CRA).
        if getattr(dep, "versions_unresolved", False):
            go_versions_unresolved = True
            why = getattr(dep, "versions_unresolved_why", "")
            if why and why not in go_notes:
                go_notes.append(why)
            if dep.properties.get("version-unresolved") == GO_UNRESOLVED:
                go_tool_missing = True
                newer = re.match(r"go\.mod asks for Go (\S+),", why)
                if newer:
                    go_needed = newer.group(1)
            if dep.properties.get("version-unresolved") == COMPOSER_UNRESOLVED:
                composer_lock_missing = True
        npm_aliases += len(dep.aliases)
        scope_raised += dep.scope_raised
        if not dep.declared and _not_component(dep.name, dep.ecosystem):
            continue  # ${ARGN} or the project depending on itself
        # A find_package behind an off-by-default option is an ALTERNATIVE —
        # it travels marked with its guard, never as a present component.
        if dep.condition:
            _add_conditional(dep.name, dep.version, dep.ecosystem,
                             dep.condition, _LOCKFILE_TIER, dep.properties,
                             purl=dep.purl or "", declared_range=dep.declared_range or "",
                             conditions=dep.conditions)
            continue
        key = (_identity(dep.name), dep.version)
        if dep.ecosystem in PURL_IDENTITY and dep.purl:
            key = ("purl:" + dep.purl, dep.version)        # #519
        found_in.setdefault(key, set()).add(dep.folder)    # #961
        if key in merged:
            continue
        # A tool / program-only Find module the scanner already marked
        # excluded (Git, OpenSSLbins) is LISTED as excluded — exactly like
        # the suite — never dropped by the skip list, so both tools show the
        # customer the same excluded set (Befund 75 issue 4).
        if not dep.declared and dep.scope == "excluded" and _is_tooling(dep.name):
            merged[key] = CheckComponent(
                name=dep.name,
                version=dep.version,
                ecosystem=dep.ecosystem,
                local_purl=dep.purl or "",
                declared_range=dep.declared_range or "",
                properties=dict(getattr(dep, "properties", {}) or {}),
                local_license=dep.license or "",
                local_license_origin=dep.license_origin if dep.license else "",
                local_hashes=dict(dep.hashes),
                local_file_hashes=dep.file_hashes,
                local_file_hashes_unnamed=dep.file_hashes_unnamed,
                source_type=dep.source_kind or "build-file",
                tier=_LOCKFILE_TIER,
                confidence=_MANIFEST_CONFIDENCE,
                scope="excluded",
                # Two different reasons reach scope="excluded" now, and a name can carry
                # both: `cmake==3.27 ; sys_platform == "win32"` is a build-tool name AND
                # marker-excluded. Dropping the reason here made the run print "test/example
                # directories or dev tooling" for it — the exact false statement cli.py
                # refuses to make, and the suite kept the reason, so the two halves disagreed.
                scope_reason=dep.scope_reason,
                markers=dep.markers,
                marker_note=dep.marker_note,
            )
            continue
        # Curated skip list (build tools, system libs) applies only to
        # name tokens from build scripts — a resolved lockfile entry is
        # a real package regardless of its name (npm bcrypt/threads/util
        # are homonyms, not tooling); declarations are never skipped.
        if (
            not dep.declared
            and dep.ecosystem in _NAME_ONLY_ECOSYSTEMS
            and is_skipped(dep.name)
        ):
            continue
        # Parser noise the collector can judge without a DB — int/char/n
        # ambiguous names go to the server, which has the DB.
        if not dep.declared and _is_parser_noise(dep.name, dep.version, dep.ecosystem):
            continue
        # Entries from jochwacht-deps.yaml are the customer's own SBOM
        # declaration: they keep the metadata written there (opt-out via
        # include_declared_metadata) and are labelled "declared" so the
        # server can tell declaration from discovery apart.
        if dep.declared:
            merged[key] = CheckComponent(
                name=dep.name,
                version=dep.version,
                ecosystem=dep.ecosystem,
                local_purl=dep.purl or "",
                declared_range=dep.declared_range or "",
                properties=dict(getattr(dep, "properties", {}) or {}),
                source_type="declared",
                tier=_LOCKFILE_TIER,
                confidence=1.0,
                supplier=(dep.supplier or "") if include_declared_metadata else "",
                license=(dep.license or "") if include_declared_metadata else "",
                purl=(dep.purl or "") if include_declared_metadata else "",
                cpe=(dep.cpe or "") if include_declared_metadata else "",
                scope=dep.scope,
                scope_reason=dep.scope_reason,
                markers=dep.markers,
                marker_note=dep.marker_note,
            )
            continue
        is_floor = dep.source_kind == "manifest"
        merged[key] = CheckComponent(
            name=dep.name,
            version=dep.version,
            ecosystem=dep.ecosystem,
            local_purl=dep.purl or "",
            declared_range=dep.declared_range or "",
            properties=dict(getattr(dep, "properties", {}) or {}),
            local_license=dep.license or "",
            local_license_origin=dep.license_origin if dep.license else "",
            local_hashes=dict(dep.hashes),
            local_file_hashes=dep.file_hashes,
            local_file_hashes_unnamed=dep.file_hashes_unnamed,
            source_type="manifest" if is_floor else "lockfile",
            tier=_LOCKFILE_TIER,
            confidence=_MANIFEST_CONFIDENCE if is_floor else _LOCKFILE_CONFIDENCE,
            scope=dep.scope,
                scope_reason=dep.scope_reason,
                markers=dep.markers,
                marker_note=dep.marker_note,
        )

    # Path 2: build-file pipeline (deterministic tiers only).
    _phase("Reading build files ...")
    tiers = set(_DEFAULT_TIERS | {_TOOL_TIER}) if with_tools else set(_DEFAULT_TIERS)
    build_files = [
        (p, kind) for p, kind in collect_build_files(path, max_depth=max_depth)
        if not _below_any(p, br_sources)
    ]
    pipeline_deps, _artifacts, _internal = run_pipeline(
        path, build_files, enabled_tiers=tiers
    )
    # Reconcile with the configured build, as the suite's analyze_with_pipeline: CMake's
    # cache (Befund 38/41), then meson-info (#701) and config.log (#704)
    pipeline_deps = _apply_cmake_conditions(pipeline_deps, path, extra_cache=build_cache)
    builds.build_reconcile(pipeline_deps, path, build_dir)
    # Cross-path match stays fuzzy (a build file writes
    # `GStreamer_video` for what the lockfile calls `gstreamer`);
    # only the identity key above is exact.
    seen_names = {normalize_dep_name(c.name) for c in merged.values()}   # #519: purl keys
    # A go.mod the Go reader of path 1 read (#368) is answered there: the
    # built set, vendor/modules.txt, or the marked requirements. The
    # pipeline's go.mod reader would add every requirement that is NOT built
    # again (coredns with Go: 11 pkg:generic entries beside the 120 built).
    go_mods_read = {f.resolve() for f in manifest_files if f.name == "go.mod"}
    roots = project_roots(path)   # #487
    for pdep in pipeline_deps:
        if (pdep.detection_method == "structured-gomod" and pdep.source_file
                and Path(pdep.source_file).resolve() in go_mods_read):
            continue
        pdep.name = strip_control_chars(pdep.name)
        # The Maven parser of the pipeline writes "group:artifact", the
        # lockfile path and the purl "group/artifact": one spelling, or the
        # same dependency comes twice and the second gets an invalid purl
        # (measured 11.11.2026 with log4j-core 2.14.1).
        if pdep.ecosystem in ("maven", "gradle") and ":" in pdep.name and "/" not in pdep.name:
            pdep.name = pdep.name.replace(":", "/", 1)
        if _not_component(pdep.name, pdep.ecosystem):
            continue  # ${ARGN} or self-dependency
        if normalize_dep_name(pdep.name) in seen_names and not builds.build_states(pdep, merged):
            continue
        # Already carried as a conditional alternative (path 1 scan_cmake):
        # the pipeline finding the same name again must not add a second,
        # bare component (Befund 78 — the duplicate the suite never emits).
        if normalize_dep_name(pdep.name) in conditional_seen:
            continue
        if pdep.ecosystem in _NAME_ONLY_ECOSYSTEMS and is_skipped(pdep.name):
            continue
        if _is_parser_noise(pdep.name, pdep.version, pdep.ecosystem):
            continue
        # A range is no version (0.22.0-b, Kuma: ts-node "^10.9.1" from a
        # package.json without lockfile): the version stays empty, the range
        # is the property jochwacht:declared-range.
        declared = ""
        # #301 (kunde3, dcm4che): an unresolved ${project.version} the same.
        if is_version_range(pdep.version) or is_placeholder(pdep.version):
            declared, pdep.version = pdep.version.strip(), ""
        key = (_identity(pdep.name), pdep.version)
        if key in merged:
            continue
        # #430: the parts INSIDE the scanned folder only — a checkout under
        # /home/ci/tests/app is no test material (as path 1, rel_parts).
        # #487: below the nearest project root (a west manifest repository
        # named example-application is the project, not an example)
        src_folder = material_folder(
            path.joinpath(*_parts_inside(Path(pdep.source_file), path)).parent,
            path, roots) if pdep.source_file else ""
        # A ≤2-char token from test material is a stripped linker flag
        # (`-lev`→ev, `-luv`→uv), not a component — the suite drops these
        # (Befund 75 parity); keeping them only cluttered the excluded list.
        if (
            not pdep.version
            and len(strip_control_chars(pdep.name)) <= 2
            and src_folder
        ):
            continue
        # Scope mirrors the suite reconciler + scan_cmake exactly: excluded ⟺ test/example/
        # contrib material, a known build tool, or a project Find module that only locates a
        # PROGRAM (Git, OpenSSLbins). A pipeline `context` (an option guard the no-cache build
        # can't decide) is informational — it does NOT make the dep a conditional the way a
        # configured scan_cmake `.condition` does; the suite lists exactly these as open entries
        # (scope ""), so must the collector (mbedtls/wolfssl/opus were wrongly excluded).
        is_excluded = bool(src_folder) or (
            pdep.ecosystem in _NAME_ONLY_ECOSYSTEMS and _is_tooling(pdep.name)
        )
        merged[key] = CheckComponent(
            name=pdep.name,
            version=pdep.version,
            ecosystem=pdep.ecosystem,
            declared_range=declared,
            source_type=pdep.detection_method or "build-file",
            tier=pdep.tier,
            confidence=pdep.confidence,
            # Kein leerer Scope mehr (Befund 81 Nachtrag: libwebsockets 15 von 30
            # ungestempelt, Produkt und Testmaterial nicht zu trennen). "optional" ist
            # die belegbare: aus einer Baudatei gelesen, ohne aufgeloesten Bau nicht
            # entscheidbar, ob sie mitgeht (#701: ein konfigurierter Bau entscheidet).
            scope="excluded" if is_excluded else "optional",
            properties={"excluded-folder": src_folder} if src_folder else {},
            scope_reason=material_reason(src_folder) if src_folder else "",
        )
        pipeline_build_state(merged[key], pdep)   # #701: what a configured build says
        maven_reason = _maven_not_shipped(pdep.scope) if pdep.ecosystem == "maven" else ""
        if maven_reason:
            # #505: the pipeline's pom reader says the scope too (an own
            # module at test scope: dcm4che-test-data)
            merged[key].scope, merged[key].scope_reason = "excluded", maven_reason
        if pdep.detection_method == "tomllib-gradle-catalog":
            # #513 (coordination 05.12.2026): a version catalog is a menu; what
            # the build uses stands in its build scripts, which are not read
            # (suite depth). A gradle.lockfile, where there is one, decides.
            merged[key].properties["not-resolved-reason"] = GRADLE_CATALOG_REASON

    # Path 3a: a Buildroot BUILD DIRECTORY (0.20): Buildroot's own SBOM, the
    # delivered files and what they prove, read by the shared core. Its
    # packages replace the legal-info/manifest.csv rows of the same build.
    build_warnings: list[str] = []
    replaced_roots: list[Path] = []
    products: list[tuple[str, str, str, str]] = []
    build_comps = _buildroot_build_components(path, record_failure, build_warnings,
                                              replaced_roots, products, run_make=run_make,
                                              incomplete=incomplete, progress=progress)
    # Path 3b: a Yocto BUILD DIRECTORY (bitbake TMPDIR, 0.20, suite-d): its
    # packages replace the *.rootfs.manifest rows of the same build.
    yocto_comps = _yocto_build_components(path, record_failure, build_warnings,
                                          replaced_roots, products, incomplete=incomplete)
    build_warnings.extend(_build_links_outside(path, max_depth=max_depth))

    # Path 3: Yocto/Buildroot BUILD OUTPUT — what is actually in the
    # customer's image (run the check in the build directory).
    try:
        build_output_deps, build_output_sources = _scan_build_output(
            path, max_depth=max_depth, replaced_roots=tuple(replaced_roots),
            warnings=build_warnings,
        )
    except Exception as exc:  # noqa: BLE001 — a reader defect, recorded, not fatal
        record_failure("build_output", "deploy/images/*.manifest | legal-info/manifest.csv", exc)
        build_output_deps, build_output_sources = [], []
    # F26: a Buildroot list read from legal-info/manifest.csv (no SBOM file,
    # no show-info) gets the same kernel/libc check as the build's own list
    from jochwacht_sbom.sbom.kernel_libc import kernel_libc_warning, missing_kernel_libc

    manifest_rows = {d.name for d in build_output_deps if d.ecosystem == "buildroot"}
    lacking = missing_kernel_libc(manifest_rows) if manifest_rows else []
    if lacking:
        said = kernel_libc_warning("Buildroot legal-info/manifest.csv", lacking)
        build_warnings.append(said)
        incomplete.append(said)
    # The same package and version from another tree is the same component:
    # listed once, the build's entry with its evidence wins.
    from_builds = {(_identity(c.name), c.version)
                   for c in build_comps + yocto_comps if c.delivered_image is None}
    # #525: a recipe of a layer or tree is only declared; what the build
    # output names is in the image and replaces it (any version of it)
    built = {(d.ecosystem, _identity(d.name)) for d in build_output_deps}
    for key in [k for k, c in merged.items()
                if c.properties.get("recipe") and (c.ecosystem, _identity(c.name)) in built]:
        del merged[key]
    for dep in build_output_deps:
        clean_dependency(dep)  # control-char hygiene
        # Resolved, installed packages — the skip list never applies.
        key = (_identity(dep.name), dep.version)
        if key in merged or key in from_builds:
            continue
        merged[key] = CheckComponent(
            name=dep.name,
            version=dep.version,
            ecosystem=dep.ecosystem,
            local_purl=dep.purl or "",
            declared_range=dep.declared_range or "",
            properties=dict(getattr(dep, "properties", {}) or {}),
            source_type="build-output",
            tier=_LOCKFILE_TIER,
            confidence=_LOCKFILE_CONFIDENCE,
        )

    # Real components first, then the marked alternatives. The
    # component COUNT and the ecosystem list cover only real components; the
    # conditional ones are surfaced through stats.conditional.
    real = in_build_wins(_fold_library_targets(list(merged.values())) + build_comps + yocto_comps)
    # #961: a Zephyr build says what is in the image; without one, the bill is
    # the west workspace, and the output says so
    from jochwacht_sbom.zephyr_build import WORKSPACE_ONLY, ZephyrBuild

    zephyr = ZephyrBuild.find(path, cmake_ctx.cache_files, build_dir)
    if zephyr is not None and zephyr.unread:
        build_warnings.append(zephyr.unread)
    elif zephyr is not None:
        folders = {id(c): found_in.get(k, set()) for k, c in merged.items()}
        real, zephyr_said = zephyr.apply(real, path, lambda c: folders.get(id(c), set()))
        build_warnings.append(zephyr_said)
    elif any(p.name == "west.yml" for p in manifest_files):
        build_warnings.append(WORKSPACE_ONLY)
    components = real + conditional_comps
    ecosystems = sorted({c.ecosystem for c in real if c.ecosystem})

    # Inc-2 twin (Reihe 19): resolve system-library VERSIONS from the
    # machine the customer runs on (pkg-config, sysroot-aware). Under the
    # data-minimisation promise only the VERSION travels for discovered
    # components — supplier/license stay reserved for declarations; the
    # server enriches from its own knowledge base.
    from jochwacht_sbom.sbom.configure_build import may_ask_this_machine
    from jochwacht_sbom.sbom.scanner import Dependency as _Dep
    from jochwacht_sbom.sbom.sysresolve import resolve_system_libraries

    _to_resolve: list[_Dep] = []
    _by_key: dict[tuple[str, str], CheckComponent] = {}
    for comp in real:
        # #476: a copy in the tree or a submodule is not the library the machine has
        # installed (a copied sqlite3.c without its header took the host's 3.45.1);
        # #700: nor is what the build did not take (an absent OpenSSL took 3.0.13)
        if {"copied-source", "git-submodule-path", "not-in-build"} & set(comp.properties or {}):
            continue
        if comp.ecosystem in ("cmake", "make", "meson", "autotools",
                              "configure", "generic") and not comp.version:
            d = _Dep(name=comp.name, version="", ecosystem=comp.ecosystem)
            _to_resolve.append(d)
            _by_key[(comp.name, comp.ecosystem)] = comp
    # #773: only beside a native build folder of this machine; without one the
    # version installed here is a guess, not the product's (the suite alike)
    if _to_resolve and may_ask_this_machine(path, build_dir, cmake_cache=cmake_ctx.has_cache,
                                            cross=cmake_ctx.cross):
        resolve_system_libraries(_to_resolve)
        for d in _to_resolve:
            if d.version:
                _by_key[(d.name, d.ecosystem)].version = d.version

    # Lifecycle mirrors the suite: a configured build (cache, #701 meson-info) or
    # resolved output (lockfile / build output) is "build" provenance; only
    # declarations is "design"; nothing found stays "".
    has_cache = cmake_ctx.has_cache or any(d.in_build or d.not_in_build for d in pipeline_deps)
    resolved = any(
        c.source_type in ("lockfile", "build-output", "declared") for c in real
    )
    if has_cache or resolved:
        lifecycle = "build"
    elif real or conditional_comps:
        lifecycle = "design"
    else:
        lifecycle = ""

    # Lockfiles whose value per package is no checksum of it (#417).
    unread_sums: set[str] = set()
    if any(p.name == "go.sum" or (p.name == "go.mod" and (p.parent / "go.sum").is_file())
           for p in manifest_files):
        unread_sums.add(GO_SUM_NOTE)
    if any(p.name == "yarn.lock" and _yarn_berry(p) for p in manifest_files):
        unread_sums.add(YARN_BERRY_NOTE)
    if any("idf-component-hash" in c.properties for c in real):
        unread_sums.add(IDF_LOCK_NOTE)
    stats = CheckStats(
        checksums_not_read=sorted(unread_sums),
        build_files_scanned=len(
            {p.resolve() for p, _kind in build_files} | {p.resolve() for p in manifest_files}
        ),
        ecosystems=ecosystems,
        build_output_sources=build_output_sources,
        own_project_entries=sorted(own_dropped),
        conditional=len(conditional_comps),
        lifecycle=lifecycle,
        go_versions_unresolved=go_versions_unresolved,
        go_notes=[strip_control_chars(n) for n in go_notes],
        go_tool_missing=go_tool_missing,
        go_needed=go_needed,
        composer_lock_missing=composer_lock_missing,
        oversized_files=file_limit.skipped_names(),
        unreadable_files=tree.unreadable_names(),
        not_understood_files=_not_understood_files(path),
        requirements_read=_requirements_read(path),
        pio_extra_missing=_pio_extra_missing(path),
        lock_unscoped=_lock_unscoped(path),
        requirements_incomplete=_requirements_incomplete(path),
        version_managed=tree.version_managed(),
        pom_parents_unread=tree.pom_parents_unread(),
        links_outside=tree.links_outside(),
        too_deep=tree.too_deep(),
        npm_aliases=npm_aliases,
        scope_raised=scope_raised,
        root_identity=_root_package_json(path),
        # One build naming its product is the product (as the suite); of several, none is.
        build_product=(
            [strip_control_chars(products[0][0]), strip_control_chars(products[0][1])]
            if len(products) == 1 and strip_control_chars(products[0][0]) else []
        ),
        build_product_kind=products[0][2] if len(products) == 1 else "",
        build_tool_version=strip_control_chars(products[0][3]) if len(products) == 1 else "",
        build_warnings=list(dict.fromkeys(strip_control_chars(w) for w in build_warnings)),
        yocto_scope_unknown=any(YOCTO_SCOPE_UNKNOWN in w for w in build_warnings),
        build_incomplete=list(dict.fromkeys(strip_control_chars(w) for w in incomplete)),
        buildroot_source_skipped=[
            Path(os.path.relpath(src, path.resolve())).as_posix() for src in br_sources
        ],
    )
    if stats.yocto_scope_unknown:
        # #537 (coordination 05.12.2026): a Yocto build whose image is not
        # determined; the layers' own recipes stay declared (#525), and say why
        from jochwacht_sbom.sbom.recipes import RECIPE_PROPERTY, YOCTO_IMAGE_UNKNOWN_REASON
        for comp in components:
            if comp.properties.get(RECIPE_PROPERTY) == "yocto":
                comp.properties["not-resolved-reason"] = YOCTO_IMAGE_UNKNOWN_REASON
    from jochwacht_sbom.sbom.meson_wraps import MesonWraps
    MesonWraps.mark(path, components)  # #698: the wrap, a fallback, never the version
    return components, stats
