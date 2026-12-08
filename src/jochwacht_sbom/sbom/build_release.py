"""The release of a Yocto or Buildroot build, as the qualifier of its purls (Gitea #731,
S8; #545).

An entry of a Yocto build belongs to the ecosystem ``yocto-<release>``, one of a Buildroot
build to ``buildroot-<release>`` (docs/kdb-cpe.md, "Einlesen einer SBOM"; the cloud's
``ecosystem_for``; the KDB holds buildroot-2025.02 and -2026.02). The purl names it the way a
distribution's purl does: ``pkg:yocto/zlib@1.3.1?distro=yocto-5.0``,
``pkg:buildroot/busybox@1.37.0?distro=buildroot-2025.08``. Nothing is guessed: without a
release the build states, the purl stays without one and the report says so.

Yocto: the image's testdata.json (the build's datastore) states it. Measured on two real builds
(jochwacht-eval, yocto-baum-scarthgap-4 and -kirkstone-104): ``DISTRO`` "poky",
``DISTRO_VERSION`` "5.0.21" / "4.0.35", ``LAYERSERIES_CORENAMES`` "scarthgap" / "kirkstone".

- The Poky version, ``DISTRO_VERSION`` "5.0.21" -> 5.0, when the distro is Poky. A distro of
  one's own states its own version there, not Yocto's: not read.
- Else oe-core's own release codename, ``LAYERSERIES_CORENAMES``, by the table of the Yocto
  Project's releases. oe-core sets it, not the distro; ``DISTRO_CODENAME`` is the distro's.
- Both stated and different, or images of one build with different releases: none.

Buildroot: the version Buildroot writes into the head of every configuration,
``# Buildroot 2025.08.2 Configuration`` (BR2_VERSION; the build's ``.config``, and
``legal-info/buildroot.config`` beside manifest.csv), as its release ``2025.08``. A development
version (``2025.11-rc1``, ``2025.08-git-...``) is no release; configurations that disagree:
none. Measured on a real build for the Xilinx ZC706 (jochwacht-eval,
buildroot-zc706-2025.08.2-3).

Kept free of suite-only code: one of the files ``ci/sync-twin.py`` copies into the collector.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import quote

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

#: The Yocto Project's releases by codename (docs.yoctoproject.org, "Release Information");
#: a codename not in it gives no release.
YOCTO_RELEASES: dict[str, str] = {
    "rocko": "2.4", "sumo": "2.5", "thud": "2.6", "warrior": "2.7",
    "zeus": "3.0", "dunfell": "3.1", "gatesgarth": "3.2", "hardknott": "3.3",
    "honister": "3.4", "kirkstone": "4.0", "langdale": "4.1", "mickledore": "4.2",
    "nanbield": "4.3", "scarthgap": "5.0", "styhead": "5.1", "walnascar": "5.2",
    "whinlatter": "5.3",
}
#: The distros of the reference distribution: their DISTRO_VERSION is the Yocto release
#: (poky/meta-poky/conf/distro)
POKY_DISTROS = frozenset({"poky", "poky-tiny", "poky-altcfg", "poky-bleeding"})
#: The report line when the build does not state its release
NOT_STATED = ("Yocto release not stated by the build (testdata.json: no Poky DISTRO_VERSION, "
              "no known LAYERSERIES_CORENAMES): purls without distro")
CONTRADICTS = "Yocto release contradictory in the build: purls without distro"
BR_NOT_STATED = ("Buildroot release not stated by the build (no \"# Buildroot <version> "
                 "Configuration\" of a release in .config / legal-info/buildroot.config): "
                 "purls without distro")
_BUILDROOT_VERSION = re.compile(r"^(\d{4}\.\d{2})(?:\.\d+)?$")

_POKY_VERSION = re.compile(r"^(\d+\.\d+)(?:\.\d+)?$")


def _one(data: Mapping[str, object]) -> str | None:
    """The release one image states; "" none, None contradictory."""
    poky = ""
    distro, version = data.get("DISTRO"), data.get("DISTRO_VERSION")
    if isinstance(distro, str) and distro in POKY_DISTROS and isinstance(version, str):
        m = _POKY_VERSION.match(version.strip())
        poky = m.group(1) if m else ""
    names = data.get("LAYERSERIES_CORENAMES")
    core = ({YOCTO_RELEASES.get(n, "?") for n in names.split()}
            if isinstance(names, str) else set())
    series = core.pop() if len(core) == 1 and "?" not in core else ""
    if poky and series and poky != series:
        return None
    return poky or series


def yocto_release(stated: Iterable[Mapping[str, object]]) -> tuple[str, str]:
    """``(yocto-<release>, "")`` of the images' testdata, or ``("", reason)``."""
    found: set[str] = set()
    for data in stated:
        release = _one(data)
        if release is None:
            return "", CONTRADICTS
        if release:
            found.add(release)
    if len(found) > 1:
        return "", CONTRADICTS
    return (f"yocto-{found.pop()}", "") if found else ("", NOT_STATED)


def buildroot_release(configs: Iterable[Path]) -> tuple[str, str]:
    """``(buildroot-<release>, "")`` of the configurations' heads, or ``("", reason)``."""
    from jochwacht_sbom.sbom.build_files import _config_version

    found: set[str] = set()
    for config in configs:
        try:
            if config.is_symlink() or not config.is_file():
                continue
            version = _config_version(config)
        except OSError:
            continue
        if version:
            m = _BUILDROOT_VERSION.match(version.strip())
            found.add(m.group(1) if m else "")      # a development version: none
    if len(found) == 1 and "" not in found:
        return f"buildroot-{found.pop()}", ""
    return "", BR_NOT_STATED


def buildroot_configs(build_dir: Path) -> list[Path]:
    """The configurations a Buildroot build folder holds, where Buildroot writes them."""
    return [build_dir / ".config", build_dir / "output" / ".config",
            build_dir / "output" / "legal-info" / "buildroot.config",
            build_dir / "legal-info" / "buildroot.config"]


def with_distro(purl: str, release: str) -> str:
    """*purl* with ``distro=<release>``; no release adds nothing, a distro the purl names
    stays. Qualifiers stay sorted by key (purl specification)."""
    if not release:
        return purl
    base, _, fragment = purl.partition("#")
    path, _, query = base.partition("?")
    pairs = [q for q in query.split("&") if q]
    if "distro" not in {q.split("=", 1)[0] for q in pairs}:
        pairs.append(f"distro={quote(release, safe='-._~')}")
    joined = f"{path}?{'&'.join(sorted(pairs))}"
    return f"{joined}#{fragment}" if fragment else joined


__all__ = ["BR_NOT_STATED", "CONTRADICTS", "NOT_STATED", "POKY_DISTROS", "YOCTO_RELEASES",
           "buildroot_configs", "buildroot_release", "with_distro", "yocto_release"]
