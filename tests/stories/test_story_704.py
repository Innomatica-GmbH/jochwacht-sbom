"""#704 (S6 of epic #706): what a configure run found decides, with the
version pkg-config gives for the run's search path.

The real configure run of openvpn 7812694 (Autoconf 2.71, Ubuntu 24.04,
libcap-ng 0.8.4 from a sysroot folder): fixture SOURCE.md. Its search path
is placed onto the real .pc files of pkgconfig_sysroot_ubuntu2404 and the
run onto this machine. 0.24.0 had OpenSSL only as the excluded port of
openvpn's Windows vcpkg manifest, libcap-ng and lzo2 "optional" without a
version. Shared with the suite (sbom/configure_build.py, suite PR #740).
"""

from __future__ import annotations

import shutil
import socket
import sys
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX, props, valid_cyclonedx

OVPN = FIX / "openvpn_7812694_configure"
SYSROOT = FIX / "pkgconfig_sysroot_ubuntu2404"
PC = "usr/lib/x86_64-linux-gnu/pkgconfig"
RECORDED_PC = "/home/builder/tools/capng/usr/lib/x86_64-linux-gnu/pkgconfig"
PKG_CONFIG = shutil.which("pkg-config")
needs_pkg_config = pytest.mark.skipif(
    PKG_CONFIG is None or sys.platform == "win32", reason="pkg-config of this machine")


def _place(log: Path, sysroot: Path, *, here: bool = True) -> None:
    """The run onto this machine (*here*), its search path onto *sysroot*
    (PKG_CONFIG_LIBDIR, the sysroot as the whole search path)."""
    text = log.read_text(encoding="utf-8")
    assert RECORDED_PC in text and "hostname = build-host" in text
    text = text.replace(RECORDED_PC, (sysroot / PC).as_posix())
    if here:
        text = text.replace("hostname = build-host", f"hostname = {socket.gethostname()}")
    text = text.replace("PKG_CONFIG='/usr/bin/pkg-config'", f"PKG_CONFIG='{PKG_CONFIG}'")
    text = text.replace("ac_cv_env_PKG_CONFIG_LIBDIR_set=\n",
                        "ac_cv_env_PKG_CONFIG_LIBDIR_set=set\n")
    text = text.replace("PKG_CONFIG_LIBDIR=''", f"PKG_CONFIG_LIBDIR='{(sysroot / PC).as_posix()}'")
    log.write_text(text, encoding="utf-8")


def _tree(tmp_path: Path, **kw: bool) -> Path:
    src = tmp_path / "openvpn"
    shutil.copytree(OVPN, src)
    shutil.copytree(SYSROOT, tmp_path / "sysroot")
    _place(src / "build" / "config.log", tmp_path / "sysroot", **kw)
    return src


def _by(run: Any, name: str, prefix: str = "pkg:generic/") -> dict[str, Any]:
    found = [c for c in run.components if c["name"] == name and c["purl"].startswith(prefix)]
    assert len(found) == 1, (name, [c["purl"] for c in run.components if c["name"] == name])
    return found[0]


@pytest.mark.story(704)
@needs_pkg_config
def test_what_configure_found_carries_its_version(bill: Any, tmp_path: Path) -> None:
    run = bill(_tree(tmp_path))
    assert run.exit_code == 0, run.output
    valid_cyclonedx(run.doc)
    openssl = _by(run, "OpenSSL")
    assert (openssl["version"], openssl["scope"]) == ("3.0.13", "required")
    assert props(openssl)["jochwacht:evidence:version"] == (
        "build/config.log: OpenSSL (pkg-config --modversion)")
    capng = _by(run, "libcap-ng")
    assert (capng["version"], capng["scope"]) == ("0.8.4", "required")
    # the Windows-only vcpkg port stays beside it, excluded
    assert _by(run, "openssl", "pkg:vcpkg/")["scope"] == "excluded"


@pytest.mark.story(704)
def test_what_configure_did_not_find_is_not_in_the_build(bill: Any, tmp_path: Path) -> None:
    src = tmp_path / "openvpn"
    shutil.copytree(OVPN, src)
    run = bill(src)
    lzo2 = _by(run, "lzo2")
    assert lzo2["scope"] == "excluded"
    assert props(lzo2)["jochwacht:not-in-build"] == "build/config.log"
    assert props(lzo2)["jochwacht:not-shipped-reason"] == (
        "not in the build: configure did not find it")


@pytest.mark.story(704)
def test_without_the_log_as_before(bill: Any, tmp_path: Path) -> None:
    """The counter-check: the same tree without config.log."""
    src = tmp_path / "openvpn"
    shutil.copytree(OVPN, src)
    (src / "build" / "config.log").unlink()
    run = bill(src)
    assert not [c for c in run.components if c["name"] == "OpenSSL"]
    assert _by(run, "lzo2")["scope"] == "optional"
    assert not _by(run, "libcap-ng").get("version")


@pytest.mark.story(704)
@needs_pkg_config
def test_a_log_of_another_machine_asks_this_one_nothing(bill: Any, tmp_path: Path) -> None:
    run = bill(_tree(tmp_path, here=False))
    openssl = _by(run, "OpenSSL")
    assert (openssl.get("version", ""), openssl["scope"]) == ("", "required")
    assert "jochwacht:evidence:version" not in props(openssl)


@pytest.mark.story(704)
@needs_pkg_config
def test_a_build_folder_outside_named_with_build_dir(bill: Any, tmp_path: Path) -> None:
    src = _tree(tmp_path)
    out = tmp_path / "out"
    shutil.move(src / "build", out)
    run = bill(src, "--build-dir", str(out))
    assert run.exit_code == 0, run.output
    openssl = _by(run, "OpenSSL")
    assert openssl["version"] == "3.0.13"
    assert props(openssl)["jochwacht:evidence:version"] == (
        "<--build-dir>/config.log: OpenSSL (pkg-config --modversion)")
    assert str(tmp_path) not in str(run.doc)
