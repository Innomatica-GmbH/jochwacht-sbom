"""The recipe a Yocto package is built from, as the package's purl (#545).

Model (docs/kdb-cpe.md of jochwacht-cloud, "Einlesen einer SBOM";
vertrag-abgleich-neu.md §5, coordination 06.12.2026): the entry is the
package (``libz1``), its purl names the recipe it is built from,
``pkg:yocto/<PN>@<PV>``: ``libz1`` -> ``pkg:yocto/zlib@1.3.1``. The build's
pkgdata states it: the file of the package in ``pkgdata/<machine>/runtime/``
names ``PN`` and ``PV`` of its recipe and the final package name
``PKG:<pkg>`` (the shared core reads the same lines for the creator).
Without pkgdata, and for a build tool (``-native``, ``nativesdk-``), the
collector writes no purl and counts the package with its reason; nothing
is guessed.
"""

from __future__ import annotations

from pathlib import Path

_FILE_LIMIT = 1 << 20      # a pkgdata runtime file holds some KB

#: why a package of a Yocto build carries no purl (counted per build)
NO_PKGDATA = "pkgdata names no recipe for it"
BUILD_TOOL = "built by a build tool recipe (-native, nativesdk-)"


class YoctoRecipes:
    """Output package name (PKG) -> (PN, PV) of its recipe, of one build."""

    @staticmethod
    def read(tmp: Path) -> dict[str, tuple[str, str]]:
        from jochwacht_sbom.sbom.build_files_yocto import _runtime_dirs, _stated_images

        stated = {Path(str(i.data["PKGDATA_DIR"])).name for i in _stated_images(tmp)
                  if isinstance(i.data.get("PKGDATA_DIR"), str)}
        recipe_of: dict[str, tuple[str, str]] = {}
        for runtime in _runtime_dirs(tmp, stated):
            for entry in sorted(runtime.iterdir()):
                pkg = entry.name
                if pkg.endswith(".packaged") or entry.is_symlink() or not entry.is_file():
                    continue
                fields: dict[str, str] = {}
                try:
                    if entry.stat().st_size > _FILE_LIMIT:
                        continue
                    for line in entry.read_text(encoding="utf-8", errors="replace").splitlines():
                        key, sep, value = line.partition(": ")
                        if sep and key in (f"PKG:{pkg}", "PN", "PV"):
                            fields[key] = value.strip()
                except OSError:
                    continue
                if fields.get("PN"):
                    recipe_of[fields.get(f"PKG:{pkg}") or pkg] = (fields["PN"],
                                                                  fields.get("PV", ""))
        return recipe_of

    @staticmethod
    def gap(recipe: tuple[str, str] | None) -> str:
        """Why a package with this recipe gets no purl; "" when it gets one."""
        if recipe is None:
            return NO_PKGDATA
        pn = recipe[0]
        if pn.endswith("-native") or pn.startswith("nativesdk-"):
            return BUILD_TOOL
        return ""
