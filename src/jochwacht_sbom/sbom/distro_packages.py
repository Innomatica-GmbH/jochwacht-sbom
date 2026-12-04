"""Debian and Alpine images: the installed packages of an unpacked root
file system (#370, Ivan's decision of 04.12.2026, variant A).

- Debian and its kin: ``var/lib/dpkg/status``, every package whose status
  is ``installed``, as ``pkg:deb/<ID>/<name>@<version>?arch=…&distro=<ID>-
  <VERSION_ID>&upstream=<source package>``.
- Alpine: ``lib/apk/db/installed``, as ``pkg:apk/<ID>/<name>@<version>?arch=
  …&distro=<ID>-<VERSION_ID>&upstream=<origin>``, with the licence apk states.

The release comes from the image's ``etc/os-release`` (else
``etc/alpine-release`` resp. ``etc/debian_version``), never from the machine
the tool runs on. The service reads ``distro=`` and ``upstream=`` (its
SbomEntriesReader: the release normalised, the source package without its
version); a code name such as ``bookworm`` is no release there.

Links inside the image are followed as the image sees them: an absolute
target (``var/run -> /run``) is taken from the image's root, ``..`` never
climbs above it (#327: a link never leaves the tree).
"""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path, PurePosixPath
from urllib.parse import quote

logger = logging.getLogger(__name__)

DPKG_STATUS = "var/lib/dpkg/status"
APK_INSTALLED = "lib/apk/db/installed"
#: A database larger than this is no package list of an image.
_MAX_BYTES = 64 * 1024 * 1024
_MAX_LINKS = 32


def in_image(root: Path, rel: str) -> Path | None:
    """*rel* inside the image at *root*, links resolved as the image sees
    them (chroot), or None when it is no regular file there."""
    parts = [p for p in PurePosixPath(rel).parts if p not in ("/", "")]
    cur = root
    hops = 0
    while parts:
        part = parts.pop(0)
        if part == ".":
            continue
        if part == "..":
            if cur != root:
                cur = cur.parent
            continue
        nxt = cur / part
        if nxt.is_symlink():
            hops += 1
            if hops > _MAX_LINKS:
                return None
            try:
                target = os.readlink(nxt)
            except OSError:
                return None
            if target.startswith("/"):
                cur = root
            parts = [p for p in PurePosixPath(target).parts if p not in ("/", "")] + parts
            continue
        cur = nxt
    try:
        return cur if cur.is_file() and not cur.is_symlink() else None
    except OSError:
        return None


def _read(root: Path, rel: str) -> str | None:
    found = in_image(root, rel)
    if found is None:
        return None
    try:
        if found.stat().st_size > _MAX_BYTES:
            return None
        return found.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def image_release(root: Path, family: str) -> tuple[str, str]:
    """``(ID, VERSION_ID)`` of the image, ``(family, "")`` when it names none."""
    ident, version = "", ""
    text = _read(root, "etc/os-release") or _read(root, "usr/lib/os-release") or ""
    for line in text.splitlines():
        key, _, value = line.partition("=")
        value = value.strip().strip('"').strip("'")
        if key.strip() == "ID":
            ident = value
        elif key.strip() == "VERSION_ID":
            version = value
    ident = ident.lower() if re.fullmatch(r"[A-Za-z0-9._-]{1,40}", ident or "") else ""
    if not re.fullmatch(r"[0-9][0-9A-Za-z._-]{0,30}", version or ""):
        version = ""
    if not version:
        fallback = "etc/alpine-release" if family == "alpine" else "etc/debian_version"
        first = (_read(root, fallback) or "").strip().split("\n", 1)[0].strip()
        if re.fullmatch(r"[0-9]+(\.[0-9]+)*", first):
            version = first
    return (ident or family), version


def _q(text: str) -> str:
    return quote(text, safe=":+~._-")


def _purl(kind: str, namespace: str, name: str, version: str, *, arch: str,
          distro: str, upstream: str) -> str:
    qualifiers = [(k, v) for k, v in (("arch", arch), ("distro", distro),
                                      ("upstream", upstream)) if v]
    tail = "&".join(f"{k}={_q(v)}" for k, v in qualifiers)
    purl = f"pkg:{kind}/{_q(namespace)}/{_q(name)}@{_q(version)}"
    return f"{purl}?{tail}" if tail else purl


def _stanzas(text: str) -> list[dict[str, str]]:
    """RFC-822 like paragraphs (dpkg status); continuation lines dropped."""
    out: list[dict[str, str]] = []
    for block in re.split(r"\n\s*\n", text):
        fields: dict[str, str] = {}
        for line in block.splitlines():
            if not line or line[0] in " \t":
                continue
            key, sep, value = line.partition(":")
            if sep:
                fields[key.strip()] = value.strip()
        if fields:
            out.append(fields)
    return out


def read_dpkg(root: Path) -> tuple[list[dict[str, str]], str]:
    """The installed packages of a dpkg database, each as
    ``{name, version, arch, source, purl}``, and the release it names
    (``debian-12``, "" when the image names none)."""
    text = _read(root, DPKG_STATUS)
    if text is None:
        return [], ""
    ident, version = image_release(root, "debian")
    distro = f"{ident}-{version}" if version else ""
    out: list[dict[str, str]] = []
    for st in _stanzas(text):
        name, ver = st.get("Package", ""), st.get("Version", "")
        status = st.get("Status", "").split()
        if not name or not ver or len(status) != 3 or status[2] != "installed":
            continue
        source = st.get("Source", "").split(" ", 1)[0] or name
        arch = st.get("Architecture", "")
        out.append({"name": name, "version": ver, "arch": arch, "source": source,
                    "purl": _purl("deb", ident, name, ver, arch=arch, distro=distro,
                                  upstream=source)})
    return out, distro


def read_apk(root: Path) -> tuple[list[dict[str, str]], str]:
    """The installed packages of an apk database, each as
    ``{name, version, arch, source, license, purl}``, and the release."""
    text = _read(root, APK_INSTALLED)
    if text is None:
        return [], ""
    ident, version = image_release(root, "alpine")
    distro = f"{ident}-{version}" if version else ""
    out: list[dict[str, str]] = []
    for block in re.split(r"\n\s*\n", text):
        fields: dict[str, str] = {}
        for line in block.splitlines():
            if len(line) > 2 and line[1] == ":" and line[0] not in fields:
                fields[line[0]] = line[2:].strip()
        name, ver = fields.get("P", ""), fields.get("V", "")
        if not name or not ver:
            continue
        source = fields.get("o", "") or name
        arch = fields.get("A", "")
        out.append({"name": name, "version": ver, "arch": arch, "source": source,
                    "license": fields.get("L", ""),
                    "purl": _purl("apk", ident, name, ver, arch=arch, distro=distro,
                                  upstream=source)})
    return out, distro
