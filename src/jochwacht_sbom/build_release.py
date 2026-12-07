"""The release of a Yocto or Buildroot build, as the qualifier of its purls.

KDB round (docs/kdb-cpe.md, "Einlesen einer SBOM"; #545): an entry of a
Yocto build belongs to the ecosystem ``yocto-<release>``, one of a Buildroot
build to ``buildroot-<release>``. The collector names the release the way a
distribution's purl does: ``pkg:yocto/zlib@1.3.1?distro=yocto-5.0``,
``pkg:buildroot/busybox@1.37.0?distro=buildroot-2025.08``. Nothing is
guessed: without a release the build states, the purl stays without one.

Yocto: the image's testdata.json (the build's datastore) states it.
- The Poky version, ``DISTRO_VERSION`` "5.0.21" → 5.0, when the distro is
  Poky. A distro of one's own states its own version there, not Yocto's.
- Else oe-core's own release codename, ``LAYERSERIES_CORENAMES``
  ("scarthgap"), by the table of the Yocto Project's releases. It is set by
  oe-core, not by the distro; ``DISTRO_CODENAME`` is the distro's and is not
  read.
- Both stated and different, or images of one build with different
  releases: none.

Buildroot: the version Buildroot writes into the head of every
configuration, ``# Buildroot 2025.08.2 Configuration`` (BR2_VERSION), as its
release ``2025.08``. A development version (``2025.11-rc1``,
``2025.08-git-…``) is no release: none.
"""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING
from urllib.parse import quote

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping
    from pathlib import Path

#: The Yocto Project's releases by codename (docs.yoctoproject.org,
#: "Release Information"); a codename not in it gives no release.
YOCTO_RELEASES: dict[str, str] = {
    "rocko": "2.4", "sumo": "2.5", "thud": "2.6", "warrior": "2.7",
    "zeus": "3.0", "dunfell": "3.1", "gatesgarth": "3.2", "hardknott": "3.3",
    "honister": "3.4", "kirkstone": "4.0", "langdale": "4.1", "mickledore": "4.2",
    "nanbield": "4.3", "scarthgap": "5.0", "styhead": "5.1", "walnascar": "5.2",
    "whinlatter": "5.3",
}
#: The distros of the Yocto Project's reference distribution: their
#: DISTRO_VERSION is the Yocto release (poky/meta-poky/conf/distro)
POKY_DISTROS = frozenset({"poky", "poky-tiny", "poky-altcfg", "poky-bleeding"})

_POKY_VERSION = re.compile(r"^(\d+\.\d+)(?:\.\d+)?$")
_BUILDROOT_VERSION = re.compile(r"^(\d{4}\.\d{2})(?:\.\d+)?$")
_BUILDROOT_HEADER = re.compile(r"^#\s*Buildroot\s+(\S+)\s+Configuration\s*$")
_HEAD_LINES = 8               # the version stands in the first lines
_TESTDATA_LIMIT = 16 << 20    # a real testdata.json is some 200 KB



class BuildRelease:
    """The release a build states, and the purls that carry it."""

    @staticmethod
    def yocto(stated: Iterable[Mapping[str, object]]) -> str:
        """``yocto-<release>`` of the images' testdata, "" when not stated."""
        found: set[str] = set()
        for data in stated:
            release = BuildRelease._yocto_one(data)
            if release is None:
                return ""          # one image contradicts itself
            if release:
                found.add(release)
        return f"yocto-{found.pop()}" if len(found) == 1 else ""

    @staticmethod
    def _yocto_one(data: Mapping[str, object]) -> str | None:
        """The release of one image; "" unknown, None contradictory."""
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

    @staticmethod
    def yocto_folder(folder: Path) -> str:
        """``yocto-<release>`` of the testdata.json files in one image folder
        (the folder of a manifest read without its build)."""
        stated: list[dict[str, object]] = []
        for testdata in sorted(folder.glob("*.testdata.json")):
            try:
                if testdata.is_symlink() or testdata.stat().st_size > _TESTDATA_LIMIT:
                    continue
                data = json.loads(testdata.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, ValueError, RecursionError):
                continue
            if isinstance(data, dict):
                stated.append(data)
        return BuildRelease.yocto(stated)

    @staticmethod
    def buildroot(version: str) -> str:
        """``buildroot-<release>`` of a Buildroot version, "" for none."""
        m = _BUILDROOT_VERSION.match(version.strip())
        return f"buildroot-{m.group(1)}" if m else ""

    @staticmethod
    def buildroot_config(config: Path) -> str:
        """``buildroot-<release>`` from the head of a Buildroot configuration
        (``.config``, ``legal-info/buildroot.config``)."""
        try:
            if config.is_symlink() or not config.is_file():
                return ""
            with config.open(encoding="utf-8", errors="replace") as fh:
                head = [fh.readline() for _ in range(_HEAD_LINES)]
        except OSError:
            return ""
        for line in head:
            m = _BUILDROOT_HEADER.match(line.strip())
            if m:
                return BuildRelease.buildroot(m.group(1))
        return ""

    @staticmethod
    def qualify(purl: str, kind: str, *, distro: str = "", upstream: str = "") -> str:
        """*purl* with ``distro=<release>`` and ``upstream=<recipe>`` when it
        is of the build's *kind* (``pkg:yocto/``, ``pkg:buildroot/``); an
        empty value adds nothing, a qualifier the purl names stays."""
        wanted = {k: v for k, v in (("distro", distro), ("upstream", upstream)) if v}
        if not wanted or not purl.startswith(f"pkg:{kind}/"):
            return purl
        base, _, fragment = purl.partition("#")
        path, _, query = base.partition("?")
        pairs = [q for q in query.split("&") if q]
        named = {q.split("=", 1)[0] for q in pairs}
        pairs += [f"{k}={quote(v, safe='-._~')}" for k, v in wanted.items() if k not in named]
        # the purl specification keeps qualifiers sorted by key
        joined = f"{path}?{'&'.join(sorted(pairs))}"
        return f"{joined}#{fragment}" if fragment else joined
