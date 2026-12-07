"""What a Yocto or Buildroot BUILD OUTPUT delivers, as components (moved
out of collector.py unchanged, ADR 0001: a changed file above 350 lines is
split; the release qualifier of the KDB round, build_release.py, is added
here): the Buildroot build, the Yocto build, and the image manifests and
legal-info/manifest.csv read without their build."""

from __future__ import annotations

import logging
import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from jochwacht_sbom.build_recipe import NO_PKGDATA, YoctoRecipes
from jochwacht_sbom.build_release import BuildRelease
from jochwacht_sbom.payload import CheckComponent

#: Confidence assigned to lockfile-derived components (structured parse).
_LOCKFILE_CONFIDENCE = 0.95
_LOCKFILE_TIER = 2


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
    products: list[tuple[str, str, str, str]],
) -> list[CheckComponent]:
    """The packages and images of every Buildroot build under *path*.

    Read by the shared core (sbom/build_files.py via buildroot_build); the
    licence by the shared rule of TR-03183-2 §6.1 (licenses.buildroot_license).
    Nothing here leaves the house: the build evidence sits in fields that are
    excluded from the payload and from the upload.
    """
    from jochwacht_sbom.buildroot_build import (
        buildroot_license_texts,
        find_buildroot_builds,
        legal_info_of,
    )
    from jochwacht_sbom.sbom.build_files import BuildrootBuild, read_buildroot_build
    from jochwacht_sbom.sbom.licenses import buildroot_license

    builds: list[BuildrootBuild] = []
    roots_read: list[Path] = []
    try:
        roots = find_buildroot_builds(path)
    except Exception as exc:  # noqa: BLE001 — a finder defect, recorded, not fatal
        record_failure("buildroot_build", "legal-info/buildroot.cdx.json", exc)
        return []
    for root in roots:
        # Per build (sicherheit-2 on a308e75): one broken build is recorded
        # and the healthy ones beside it stay in the bill.
        try:
            with _reader_warnings(warnings):
                build = read_buildroot_build(root)
                own = _buildroot_own_version(root) if build is not None else ""
        except Exception as exc:  # noqa: BLE001 — a reader defect, recorded, not fatal
            record_failure("buildroot_build", "legal-info/buildroot.cdx.json", exc)
            continue
        if build is None:
            continue
        builds.append(build)
        roots_read.append(root)
        read_roots.append(root.resolve())
        where = Path(os.path.relpath(root, path)).as_posix()
        warnings.extend(f"Buildroot build at {where}: {w}" for w in build.warnings)
        products.append((build.product_name, build.product_version, "buildroot", own))
    from jochwacht_sbom.sbom.classify import strip_control_chars

    # Buildroot's SBOM is foreign text: control, format and separator
    # characters leave name, version, purl, CPE and licence before anything
    # else sees them (the same rule as clean_dependency on the other paths).
    # A purl that needs cleaning is dropped, never repaired.
    clean = strip_control_chars

    def clean_patch(patch: Any) -> dict[str, Any]:
        return {k: clean(v) if isinstance(v, str) else v for k, v in dict(patch).items()}

    out: list[CheckComponent] = []
    for build, built_at in zip(builds, roots_read, strict=True):
        legal_info = legal_info_of(built_at)
        # KDB round: the build's release as the purl's distro (build_release.py)
        release = (BuildRelease.buildroot(_buildroot_own_version(built_at))
                   or BuildRelease.buildroot_config(legal_info / "buildroot.config"))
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
            origin = "buildroot:legal-info/buildroot.cdx.json"
            if said is not None and said.evidence:
                origin = f"{origin}; {clean(said.evidence)}"
            out.append(CheckComponent(
                name=clean(pkg.name), version=clean(pkg.version), ecosystem="buildroot",
                local_purl=_buildroot_purl(pkg, release),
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


def _buildroot_purl(pkg: Any, release: str) -> str:
    """The purl names the package, Buildroot's recipe (#545, coordination
    07.12.2026): ``host-acl`` is acl's build for the host (package/acl/acl.mk;
    in Buildroot's SBOM its name is ``acl``, its bom-ref ``host-acl``), so
    ``pkg:buildroot/acl``; host and target stay apart by their scope. A purl
    Buildroot's SBOM states stays. A purl that needs cleaning is dropped."""
    from jochwacht_sbom.sbom.buildoutput import _purl
    from jochwacht_sbom.sbom.classify import _purl_needs_cleaning

    package = pkg.bom_ref if pkg.bom_ref.startswith("host-") else pkg.name
    made = (f"pkg:buildroot/{package}@{pkg.version}" if pkg.version
            else f"pkg:buildroot/{package}")       # the shared core's own (build_files.py)
    purl = _purl("buildroot", pkg.name, pkg.version) if pkg.purl == made else pkg.purl
    return "" if _purl_needs_cleaning(purl) else BuildRelease.qualify(purl, "buildroot", release)


#: The words of a Yocto build whose image's packages are unknown; the CLI
#: keys its empty-bill text on them (sicherheit-2 H2).
YOCTO_SCOPE_UNKNOWN = "the scope of delivery is unknown"


def _yocto_build_components(
    path: Path, record_failure: Any, warnings: list[str], read_roots: list[Path],
    products: list[tuple[str, str, str, str]],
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
    from jochwacht_sbom.sbom.buildoutput import _purl
    from jochwacht_sbom.sbom.classify import strip_control_chars as clean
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
    from jochwacht_sbom.sbom.build_files_yocto import _stated_images

    for read in reads:
        build = read.build
        # KDB round: the release the images' testdata states (build_release.py)
        release = BuildRelease.yocto(i.data for i in _stated_images(read.tmp_dir))
        recipe_of = YoctoRecipes.read(read.tmp_dir)
        without: dict[str, int] = {}
        read_roots.append(read.tmp_dir.resolve())
        where = os.path.relpath(read.tmp_dir, path)
        warnings.extend(f"Yocto build at {Path(where).as_posix()}: {w}" for w in build.warnings)
        products.append((build.product_name, build.product_version, "yocto", ""))
        for (raw_name, raw_version), entry in zip(read.packages, build.entries, strict=True):
            name, version = clean(raw_name), clean(raw_version)
            # the purl names the recipe (build_recipe.py); none without pkgdata
            recipe = recipe_of.get(raw_name)
            gap = YoctoRecipes.gap(recipe)
            if gap:
                without[gap] = without.get(gap, 0) + 1
            out.append(CheckComponent(
                name=name, version=version, ecosystem="yocto",
                local_purl=("" if gap or recipe is None else BuildRelease.qualify(
                    _purl("yocto", clean(recipe[0]), clean(recipe[1])), "yocto", release)),
                source_type="build-output",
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
        warnings.extend(f"Yocto build at {Path(where).as_posix()}: {n} of "
                        f"{len(read.packages)} packages carry no purl: {why}"
                        for why, n in sorted(without.items()))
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
        # without its build there is no pkgdata to name the recipe: no purl
        # (build_recipe.py), the packages counted with that reason
        for dep in found:
            dep.purl = ""
        if warnings is not None:
            warnings.append(f"yocto image manifest {mf.name}: {len(found)} of {len(found)} "
                            f"packages carry no purl: {NO_PKGDATA} (read without its build)")
        deps.extend(found)
        sources.append(f"yocto image manifest {mf.name} ({len(found)} packages)")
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
        release = BuildRelease.buildroot_config(legal / "buildroot.config")
        for dep in found:
            dep.purl = BuildRelease.qualify(dep.purl or "", "buildroot", release) or dep.purl
        deps.extend(found)
        sources.append(f"buildroot legal-info manifest.csv ({len(found)} packages)")
    return deps, sources

