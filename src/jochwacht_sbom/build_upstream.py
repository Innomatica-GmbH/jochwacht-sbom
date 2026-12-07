"""Which recipe built a Yocto package: the purl's ``upstream`` (KDB round).

Order of the coordination, 07.12.2026 (model "gebaut aus", backend): the
purls of a build's entries name their recipe as ``upstream``:
``pkg:yocto/libattr1@2.5.1?distro=yocto-5.0&upstream=attr``. Yocto: the
recipe's name PN, as pkgdata states it for the output package (its file in
``pkgdata/<machine>/runtime/`` names ``PN`` and the final package name
``PKG:<pkg>``; the shared core reads the same lines for the creator).
Buildroot: a package is its own recipe, its name. A package pkgdata does not
name gets no ``upstream``: nothing is guessed.
"""

from __future__ import annotations

from pathlib import Path

_LINE_LIMIT = 1 << 20      # a pkgdata runtime file holds some KB


class YoctoUpstream:
    """Output package name (PKG) -> recipe (PN) of one Yocto build."""

    @staticmethod
    def read(tmp: Path) -> dict[str, str]:
        from jochwacht_sbom.sbom.build_files_yocto import _runtime_dirs, _stated_images

        stated = {Path(str(i.data["PKGDATA_DIR"])).name for i in _stated_images(tmp)
                  if isinstance(i.data.get("PKGDATA_DIR"), str)}
        recipe_of: dict[str, str] = {}
        for runtime in _runtime_dirs(tmp, stated):
            for entry in sorted(runtime.iterdir()):
                pkg = entry.name
                if (pkg.endswith(".packaged") or entry.is_symlink() or not entry.is_file()):
                    continue
                fields: dict[str, str] = {}
                try:
                    if entry.stat().st_size > _LINE_LIMIT:
                        continue
                    for line in entry.read_text(encoding="utf-8", errors="replace").splitlines():
                        key, sep, value = line.partition(": ")
                        if sep and key in (f"PKG:{pkg}", "PN"):
                            fields[key] = value.strip()
                except OSError:
                    continue
                if fields.get("PN"):
                    recipe_of[fields.get(f"PKG:{pkg}") or pkg] = fields["PN"]
        return recipe_of
