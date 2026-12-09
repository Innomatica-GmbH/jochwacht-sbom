"""The purl of a Yocto entry names the recipe it was built from (Gitea #403, F19 source 3).

``pkg:yocto/<recipe>@<PV>`` (purl type ``yocto``, name = recipe, no namespace): ``libz1`` is
built from ``pkg:yocto/zlib@1.3.1``. The entry keeps its package name; the purl says "built
from", so ``libz1``, ``libz-dev`` and ``libz-dbg`` carry the same purl.

Read from pkgdata only (``pkgdata/<machine>/runtime/<package>``: ``PN``, ``PV`` and
``PKG:<package>``, the installed name), of the stated ``PKGDATA_DIR`` of the build, and only
packages with their ``.packaged`` marker. The version is PV as Yocto resolves it: a PV
with ``AUTOINC`` (linux-yocto ``5.15.201+gitAUTOINC+b75d71b7f2_b5ccd2e275``) is the
package's ``PKGV`` (``5.15.201+git0+b75d71b7f2_b5ccd2e275``, the version of the built
package and of the image manifest) when PKGV is exactly that PV with a number for
``AUTOINC``; else PV without the part that holds ``AUTOINC`` (``5.15.201``), and without
anything before it no purl. A name that is a recipe itself (a recipe document of
create-spdx) gets the purl of that recipe. Nothing is guessed: without pkgdata, for a package
pkgdata does not name, for a build tool (``-native``, ``nativesdk-``) and for the source
documents of create-spdx (``glibc-source-1``) there is no purl, and
the report counts it with its reason. A purl the bill already carries is the customer's
statement and stays. #731: the purl carries the release the build states,
``?distro=yocto-5.0`` (build_release.py); without one, none, and the report says why.

Kept free of suite-only code: one of the files ``ci/sync-twin.py`` copies into the collector,
which wires it into its own Yocto reading.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import quote

from jochwacht_sbom.sbom.build_files_yocto import _runtime_dirs, _stated_images, _tmp_dir

if TYPE_CHECKING:
    from jochwacht_sbom.sbom.scanner import Dependency

NO_PKGDATA = "no pkgdata in the build directory"
UNRESOLVED = "version not resolved by the build (AUTOINC)"
NOT_IN_PKGDATA = "package not named in pkgdata"
BUILD_TOOL = "build tool (-native/nativesdk-)"
SOURCE = "source of a recipe (create-spdx <recipe>-source-<n>), not built"
_SOURCE = re.compile(r".+-source-\d+")


def recipe_purl(recipe: str, version: str) -> str:
    """``pkg:yocto/<recipe>@<version>``, name and version percent-encoded."""
    return f"pkg:yocto/{quote(recipe, safe='')}@{quote(version, safe='.+-_~')}"


def resolved_version(pv: str, pkgv: str) -> str:
    """PV as Yocto resolves it (see the module): PKGV, PV before its ``AUTOINC`` part, or ""."""
    if "AUTOINC" not in pv:
        return pv
    if pkgv and re.fullmatch(re.escape(pv).replace("AUTOINC", r"[0-9]+"), pkgv):
        return pkgv
    head = pv.partition("AUTOINC")[0]          # "5.15.201+git"
    return head.rpartition("+")[0]              # "5.15.201"; "" when nothing before it


def _fields(path: Path) -> dict[str, str]:
    fields: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        key, sep, value = line.partition(": ")
        if sep:
            fields[key] = value.strip()
    return fields


def built_from(build_dir: Path) -> dict[str, tuple[str, str]] | None:
    """Installed package name and recipe name -> (recipe, PV); ``None`` without pkgdata."""
    tmp = _tmp_dir(build_dir)
    if tmp is None:
        return None
    stated = {Path(str(i.data["PKGDATA_DIR"])).name for i in _stated_images(tmp)
              if isinstance(i.data.get("PKGDATA_DIR"), str)}
    dirs = _runtime_dirs(tmp, stated)
    if not dirs:
        return None
    packages: dict[str, tuple[str, str]] = {}
    recipes: dict[str, tuple[str, str]] = {}
    for runtime in dirs:
        for entry in sorted(runtime.iterdir()):
            pkg = entry.name
            if pkg.endswith(".packaged") or entry.is_symlink() or not entry.is_file() \
                    or not (runtime / f"{pkg}.packaged").is_file():
                continue
            try:
                fields = _fields(entry)
            except OSError:
                continue
            recipe, version = fields.get("PN", ""), fields.get("PV", "")
            if recipe and version:
                version = resolved_version(version, fields.get("PKGV", ""))
                packages.setdefault(fields.get(f"PKG:{pkg}") or pkg, (recipe, version))
                recipes.setdefault(recipe, (recipe, version))
    return {**recipes, **packages}


def _is_build_tool(name: str) -> bool:
    return name.endswith("-native") or name.startswith("nativesdk-")


def apply_recipe_purls(deps: Iterable[Dependency], build_dir: Path) -> list[str]:
    """Set the purl of every Yocto entry without one; return the report lines.

    ``deps`` are the entries the build gave (ecosystem ``yocto``) whose purl is not the
    customer's: the caller passes them with ``purl`` empty.
    """
    from jochwacht_sbom.sbom.build_release import with_distro, yocto_release

    origin = built_from(build_dir)
    tmp = _tmp_dir(build_dir) if origin is not None else None
    release, no_release = yocto_release(i.data for i in _stated_images(tmp)) if tmp else ("", "")
    given = 0
    missing: Counter[str] = Counter()
    for dep in deps:
        if dep.purl:
            continue
        if _is_build_tool(dep.name):
            missing[BUILD_TOOL] += 1
        elif _SOURCE.fullmatch(dep.name):
            missing[SOURCE] += 1
        elif origin is None:
            missing[NO_PKGDATA] += 1
        elif dep.name in origin and not origin[dep.name][1]:
            missing[UNRESOLVED] += 1
        elif dep.name in origin:
            dep.purl = with_distro(recipe_purl(*origin[dep.name]), release)
            given += 1
        else:
            missing[NOT_IN_PKGDATA] += 1
    lines = [no_release] if given and no_release else []
    if not missing:
        return lines
    reasons = ", ".join(f"{reason}: {count}" for reason, count in sorted(missing.items()))
    return [*lines, f"Yocto entries without purl (built from unknown): "
                    f"{sum(missing.values())} ({reasons})"]


__all__ = ["BUILD_TOOL", "NOT_IN_PKGDATA", "NO_PKGDATA", "SOURCE", "UNRESOLVED",
           "apply_recipe_purls", "built_from", "recipe_purl", "resolved_version"]
