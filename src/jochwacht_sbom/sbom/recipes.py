"""Recipes and packages of build systems that build a whole image (#525).

A Yocto layer, a Buildroot external tree and an OpenWrt feed are menus:
what the image holds, and in which version, the build decides (IMAGE_INSTALL,
the defconfig, .config with Kconfig's select). Decided by the coordination
05.12.2026: the tree's own recipes and packages are named, as "declared,
not resolved" — scope optional, jochwacht:not-resolved-reason pointing to
the build system's own SBOM — with name and version from literals only:

- Yocto: ``<PN>_<PV>.bb`` (``_git``: no version), or a literal
  ``PV = "1.2"`` in the recipe; a ``.bbappend`` changes another layer's
  recipe and is only named (diagnosis, yocto-bbappend);
- Buildroot: ``package/<name>/<name>.mk`` below an ``external.desc``, its
  ``<NAME>_VERSION``; a defconfig of the tree that sets
  ``BR2_PACKAGE_<NAME>=y`` is a condition (``defconfig <name>``), never
  required: Kconfig's select is not followed;
- OpenWrt: a Makefile that includes package.mk and calls BuildPackage or
  KernelPackage, its ``PKG_NAME`` and ``PKG_VERSION``.

No variable is resolved (a value with ``${…}`` or ``$(…)`` is no version),
nothing is included, nothing runs.
"""

from __future__ import annotations

import re
from pathlib import Path

from jochwacht_sbom.core.log import get_logger
from jochwacht_sbom.sbom.scanner import Dependency, _not_understood

logger = get_logger(__name__)

YOCTO_REASON = (
    "Yocto recipe of a layer: declared, not resolved (whether the image holds it, and "
    "in which version, the build decides); use the build system's SBOM: "
    'INHERIT += "create-spdx", or run this tool in the build directory')
#: #537: beside a Yocto build whose image's packages are unknown
YOCTO_IMAGE_UNKNOWN_REASON = (
    "Yocto recipe: image not determined (the build's image manifest is missing), "
    "declared, not resolved; use the build system's SBOM: INHERIT += \"create-spdx\"")
BUILDROOT_REASON = (
    "Buildroot package of an external tree: declared, not resolved (whether the image "
    "holds it the configuration decides); use the build system's SBOM: "
    "make show-info | utils/generate-cyclonedx, or run this tool in the build directory")
OPENWRT_REASON = (
    "OpenWrt package: declared, not resolved (whether the image holds it the "
    "configuration decides); use the build system's SBOM: CONFIG_JSON_CYCLONEDX_SBOM "
    "(*.bom.cdx.json)")

#: what kind of recipe a component comes from (jochwacht:recipe)
RECIPE_PROPERTY = "recipe"

_MAX_BYTES = 512 * 1024
_VARIABLE = re.compile(r"\$[{(]")
#: a version from a file name that is none (foo_git.bb)
_NO_VERSION = {"git", "svn", "hg", "cvs", "bzr"}


def _text(path: Path) -> str | None:
    try:
        if path.stat().st_size > _MAX_BYTES:
            _not_understood(path, "larger than 512 KiB, not read")
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        _not_understood(path, exc)
        return None


def _literal(value: str) -> str:
    """A value without variables, quotes and comments stripped; "" else."""
    value = value.split(" #", 1)[0].strip().strip('"').strip("'").strip()
    return "" if not value or _VARIABLE.search(value) or "$$" in value else value


def _dep(kind: str, name: str, version: str, reason: str, *, path: Path,
         root: Path | None) -> Dependency:
    from urllib.parse import quote

    purl = f"pkg:{kind}/{quote(name, safe='')}" + (
        f"@{quote(version, safe='.+-_~')}" if version else "")
    dep = Dependency(name=name, version=version, ecosystem=kind, purl=purl,
                     scope="optional", source_kind="manifest")
    dep.properties["not-resolved-reason"] = reason
    dep.properties[RECIPE_PROPERTY] = kind
    try:
        dep.properties["recipe-file"] = (
            path.resolve().relative_to(root.resolve()).as_posix() if root else path.name)
    except (ValueError, OSError):
        dep.properties["recipe-file"] = path.name
    return dep


# -- Yocto --------------------------------------------------------------------

_PV = re.compile(r"^PV[ \t]*(?:\?\?=|\?=|:=|=)[ \t]*([^\n]*)$", re.M)
#: an image recipe (it builds the image, it is no package of it): it
#: inherits image/core-image, sets IMAGE_INSTALL or includes another image
#: (meta-raspberrypi rpi-test-image: include …/core-image-base.bb)
_IMAGE = re.compile(r"^(?:inherit[ \t]+[^\n#]*\b(?:core-image|image)\b"
                    r"|IMAGE_INSTALL\b"
                    r"|(?:include|require)[ \t]+\S*images/\S+\.bb\b)", re.M)


def read_bitbake_recipe(path: Path, root: Path | None = None) -> list[Dependency]:
    """One ``.bb`` recipe: PN and PV from the file name, a literal PV in the
    recipe wins (as in BitBake); an image or a package group is no
    component."""
    stem = path.name.removesuffix(".bb")
    name, _, file_pv = stem.partition("_")
    if not name or name.startswith("packagegroup-"):
        return []
    text = _text(path)
    if text is None or _IMAGE.search(text):
        return []
    assigned = _PV.findall(text)
    if assigned:
        version = _literal(assigned[-1])          # the last plain assignment
    else:
        version = "" if file_pv.lower() in _NO_VERSION else file_pv
    return [_dep("yocto", name, version, YOCTO_REASON, path=path, root=root)]


# -- Buildroot ----------------------------------------------------------------

def _buildroot_variable(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "_", name).upper()


def _defconfigs(top: Path) -> list[Path]:
    """``configs/*_defconfig`` below *top*, hidden folders left out."""
    found = [p for p in top.rglob("*_defconfig")
             if p.parent.name == "configs" and p.is_file()
             and not any(part.startswith(".") for part in p.relative_to(top).parts)]
    return sorted(found)


def read_buildroot_external(desc: Path, root: Path | None = None) -> list[Dependency]:
    """The packages of the external tree whose ``external.desc`` is *desc*."""
    tree_dir = desc.parent
    selected: dict[str, list[str]] = {}
    # the defconfigs of the scanned folder: OpenIPC keeps them beside the
    # tree (br-ext-chip-*/configs), not in it
    for defconfig in _defconfigs((root or tree_dir).resolve()):
        text = _text(defconfig)
        for var in re.findall(r"^BR2_PACKAGE_([A-Z0-9_]+)=y[ \t]*$", text or "", re.M):
            selected.setdefault(var, []).append(f"defconfig {defconfig.name}")
    for var, names in selected.items():
        selected[var] = sorted(set(names))
    out: list[Dependency] = []
    for mk in sorted((tree_dir / "package").glob("*/*.mk")):
        name = mk.stem
        if mk.parent.name != name:
            continue                          # a helper .mk, not the package's
        text = _text(mk)
        if text is None:
            continue
        var = _buildroot_variable(name)
        site_method = re.search(rf"^{var}_SITE_METHOD[ \t]*[:?]?=[ \t]*(\S+)", text, re.M)
        if site_method and site_method.group(1).strip() == "local":
            continue                          # the project's own source
        # [ \t], never \s: an empty value must not take the next line
        version = re.findall(rf"^{var}_VERSION[ \t]*[:?]?=[ \t]*([^\n]*)$", text, re.M)
        dep = _dep("buildroot", name, _literal(version[-1]) if version else "",
                   BUILDROOT_REASON, path=mk, root=root)
        if selected.get(var):
            dep.conditions = selected[var]
            dep.condition = ", ".join(dep.conditions)
        out.append(dep)
    logger.info("Found %d packages in the external tree %s", len(out), tree_dir)
    return out


# -- OpenWrt ------------------------------------------------------------------

OPENWRT_PACKAGE = (re.compile(r"include\s+\$\(INCLUDE_DIR\)/package\.mk"),
                   re.compile(r"\$\(call\s+(?:Build|Kernel)Package\b"))


def is_openwrt_package(text: str) -> bool:
    return all(p.search(text) for p in OPENWRT_PACKAGE)


def is_openwrt_package_file(path: Path) -> bool:
    """Whether the Makefile *path* is an OpenWrt package's (#521, #525)."""
    try:
        if path.stat().st_size > _MAX_BYTES:
            return False
        return is_openwrt_package(path.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return False


def read_openwrt_package(path: Path, root: Path | None = None) -> list[Dependency]:
    """An OpenWrt package Makefile: PKG_NAME and PKG_VERSION, literal."""
    text = _text(path)
    if text is None or not is_openwrt_package(text):
        return []
    names = re.findall(r"^PKG_NAME[ \t]*[:?]?=[ \t]*([^\n]*)$", text, re.M)
    versions = re.findall(r"^PKG_VERSION[ \t]*[:?]?=[ \t]*([^\n]*)$", text, re.M)
    name = _literal(names[-1]) if names else ""
    if not name:
        _not_understood(path, "PKG_NAME is no literal, not read")
        return []
    dep = _dep("openwrt", name, _literal(versions[-1]) if versions else "",
               OPENWRT_REASON, path=path, root=root)
    # coordination 05.12.2026: a git source's PKG_SOURCE_VERSION is its
    # commit, the same jochwacht:git-commit as of other git sources
    proto = re.findall(r"^PKG_SOURCE_PROTO[ \t]*[:?]?=[ \t]*([^\n]*)$", text, re.M)
    commit = re.findall(r"^PKG_SOURCE_VERSION[ \t]*[:?]?=[ \t]*([^\n]*)$", text, re.M)
    commit_value = _literal(commit[-1]) if commit else ""
    if proto and _literal(proto[-1]) == "git" and _COMMIT.fullmatch(commit_value):
        dep.properties["git-commit"] = commit_value.lower()
    return [dep]


_COMMIT = re.compile(r"[0-9a-fA-F]{7,40}")
