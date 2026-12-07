"""The purl and the bom-ref of a component in the local bill.

Moved out of sbom_out.py (ADR 0001: a changed file above 350 lines is
split) when #545 added its rule: a package of a Yocto or Buildroot build
carries only the purl its reader wrote. Without one (a Yocto package whose
recipe pkgdata does not name, build_recipe.py) no purl is made up: the
service takes ``pkg:generic`` for no known purl, and the model says no purl
then (docs/kdb-cpe.md of jochwacht-cloud, "Einlesen einer SBOM").
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from jochwacht_sbom.sbom.scanner import _make_purl

if TYPE_CHECKING:
    from jochwacht_sbom.payload import CheckComponent

#: ecosystems whose packages get a purl from their build's reader only
_BUILD_READ = frozenset({"yocto", "buildroot"})


class BillPurl:
    """purl and bom-ref by the suite's rule."""

    @staticmethod
    def of(comp: CheckComponent) -> str:
        """The declared purl, else the one the reader found, else built the way
        the suite builds it (same ``_make_purl``), except for a package of a
        build (above)."""
        if comp.purl or comp.local_purl:
            return comp.purl or comp.local_purl
        if not comp.name:
            return ""
        if (comp.ecosystem in _BUILD_READ and comp.source_type == "build-output"
                and comp.delivered_image is None):
            return ""
        return _make_purl(comp.ecosystem, comp.name, comp.version)

    @staticmethod
    def bom_ref(comp: CheckComponent) -> str:
        """The suite's rule: purl, else name@version, else name."""
        purl = BillPurl.of(comp)
        if purl:
            return purl
        return f"{comp.name}@{comp.version}" if comp.version else comp.name
