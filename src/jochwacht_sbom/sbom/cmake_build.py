"""What a configured build states, written the collector's way (#700, #701, #703).

The suite carries the same facts in fields of its Dependency; the collector
in ``properties`` (``jochwacht:<key>``). The rules and the words are the
shared ones of :mod:`jochwacht_sbom.sbom.build_folder`.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from jochwacht_sbom.analyzer.normalize import normalize_dep_name
from jochwacht_sbom.sbom.build_folder import (
    EVIDENCE_VERSION,
    NOT_IN_BUILD,
    not_in_build_reason,
)
from jochwacht_sbom.sbom.configure_build import asks_this_machine
from jochwacht_sbom.sbom.configure_build import reconcile as configure_reconcile
from jochwacht_sbom.sbom.meson_build import NOT_FOUND
from jochwacht_sbom.sbom.meson_build import reconcile as meson_reconcile

if TYPE_CHECKING:
    from pathlib import Path

    from jochwacht_sbom.analyzer.models import BuildFileDependency
    from jochwacht_sbom.payload import CheckComponent
    from jochwacht_sbom.sbom.cmake_conditions import CMakeContext, FindPackageHit


def not_in_build_fields(hit: FindPackageHit, ctx: CMakeContext) -> dict[str, Any]:
    """The fields of a find_package the configured build does not take (its
    branch, #703: a file it did not read): listed, scope "excluded", not in
    the build, with the file stating it."""
    # the scanner imports this module
    from jochwacht_sbom.sbom.scanner import _make_purl

    return {
        "name": hit.name, "version": "", "ecosystem": "cmake", "source_kind": "",
        "purl": _make_purl("cmake", hit.name, ""),
        "scope": "excluded",
        "scope_reason": not_in_build_reason(hit.why or
            f"the configured build does not take this branch ({hit.condition})"),
        "properties": {NOT_IN_BUILD: hit.evidence or ", ".join(ctx.cache_files)},
        "declared_range": f">={hit.version}" if hit.version else "",
    }


def in_build_wins(comps: list[CheckComponent]) -> list[CheckComponent]:
    """#703: a name the build takes in one file is in the build; another file
    the build did not read (or a branch it did not take) adds no second row."""
    built = {(c.name.lower(), c.ecosystem) for c in comps
             if NOT_IN_BUILD not in (c.properties or {})}
    return [c for c in comps if NOT_IN_BUILD not in (c.properties or {})
            or (c.name.lower(), c.ecosystem) not in built]


def unread(deps: list[Any], ctx: CMakeContext, path: Path) -> list[Any]:
    """#703: the declarations of a CMake file the configured build did not
    read (FetchContent): listed, not in the build."""
    if ctx.unread(path):
        for dep in deps:
            dep.scope, dep.scope_reason = "excluded", not_in_build_reason(ctx.UNREAD)
            dep.properties[NOT_IN_BUILD] = ", ".join(ctx.read_lists)
            dep.properties.pop("not-resolved-reason", None)   # #541: decided now
    return deps


def version_evidence(version: str, evidence: str) -> dict[str, str]:
    """The properties of a version a configured build states (none without)."""
    return {EVIDENCE_VERSION: evidence} if version and evidence else {}


def pipeline_build_state(comp: CheckComponent, pdep: BuildFileDependency) -> None:
    """A pipeline entry a configured build decided (#701, meson_build.py):
    found → in the build ("required"), with the evidence of its version; not
    found → excluded, not in the build. Test material keeps its reason."""
    if comp.scope == "excluded":
        return
    if pdep.not_in_build:
        comp.scope = "excluded"
        comp.scope_reason = not_in_build_reason(pdep.not_in_build_why or NOT_FOUND)
        comp.properties[NOT_IN_BUILD] = pdep.not_in_build
    elif pdep.in_build:
        comp.scope = "required"
        comp.properties.update(version_evidence(comp.version, pdep.version_evidence))


def build_reconcile(deps: list[Any], path: Path, extra: Path | None) -> None:
    """What a configured Meson build (#701) and a completed configure run
    (#704, config.log) say on the pipeline's entries; CMake's cache before."""
    meson_reconcile(deps, path, extra=extra)
    configure_reconcile(deps, path, extra=extra)


def build_states(pdep: Any, merged: dict[tuple[str, str], CheckComponent]) -> bool:
    """#704: what a configured build states beats a declaration of the
    sources. A pipeline entry a build folder decided (found, or not in the
    build) replaces the entries of its name that carry no version and ship
    (openvpn: find_package(OpenSSL) of its Windows CMakeLists.txt, while
    configure found openssl 3.0.13); an excluded entry stays beside it, one
    with a version wins as before. One the build found also replaces an
    excluded entry under its own key (same name, same version): they cannot
    stand side by side, and the build's word is the stronger (as the suite's
    check collector)."""
    if not (pdep.in_build or pdep.not_in_build):
        return False
    name = normalize_dep_name(pdep.name)
    rows = [key for key, comp in merged.items() if normalize_dep_name(comp.name) == name]
    if any(merged[key].version for key in rows):
        return False
    own = (pdep.name.strip().lower(), pdep.version)
    for key in rows:
        if merged[key].scope != "excluded" or (pdep.in_build and key == own):
            del merged[key]
    return True


__all__ = ["asks_this_machine", "build_reconcile", "build_states", "in_build_wins",
           "meson_reconcile", "not_in_build_fields", "pipeline_build_state", "unread",
           "version_evidence"]
