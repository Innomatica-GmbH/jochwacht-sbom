"""What a configured build states, written the collector's way (#700, #701).

The suite carries the same facts in fields of its Dependency; the collector
in ``properties`` (``jochwacht:<key>``). The rules and the words are the
shared ones of :mod:`jochwacht_sbom.sbom.build_folder`.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from jochwacht_sbom.sbom.build_folder import (
    EVIDENCE_VERSION,
    NOT_IN_BUILD,
    not_in_build_reason,
)
from jochwacht_sbom.sbom.meson_build import NOT_FOUND
from jochwacht_sbom.sbom.meson_build import reconcile as meson_reconcile

if TYPE_CHECKING:
    from jochwacht_sbom.analyzer.models import BuildFileDependency
    from jochwacht_sbom.payload import CheckComponent
    from jochwacht_sbom.sbom.cmake_conditions import CMakeContext, FindPackageHit


def not_in_build_fields(hit: FindPackageHit, ctx: CMakeContext) -> dict[str, Any]:
    """The fields of a find_package whose branch the configured build does
    not take: listed, scope "excluded", not in the build, with the cache."""
    # the scanner imports this module
    from jochwacht_sbom.sbom.scanner import _make_purl

    return {
        "name": hit.name, "version": "", "ecosystem": "cmake", "source_kind": "",
        "purl": _make_purl("cmake", hit.name, ""),
        "scope": "excluded",
        "scope_reason": not_in_build_reason(
            f"the configured build does not take this branch ({hit.condition})"),
        "properties": {NOT_IN_BUILD: ", ".join(ctx.cache_files)},
        "declared_range": f">={hit.version}" if hit.version else "",
    }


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
        comp.scope_reason = not_in_build_reason(NOT_FOUND)
        comp.properties[NOT_IN_BUILD] = pdep.not_in_build
    elif pdep.in_build:
        comp.scope = "required"
        comp.properties.update(version_evidence(comp.version, pdep.version_evidence))


__all__ = ["meson_reconcile", "not_in_build_fields", "pipeline_build_state",
           "version_evidence"]
