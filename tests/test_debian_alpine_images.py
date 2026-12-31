"""#370 (Ivan 04.12.2026, variant A): the tool reads the package lists of
unpacked Debian and Alpine images.

kunde4/kunde5 (0.21.1, 03.12.2026): an unpacked bookworm-slim (88 packages)
and an Alpine minirootfs 3.21 (15 packages) gave "No supported build system
found", and the message named neither dpkg nor apk. The fixtures are the
real files of both images (SOURCE.md); the links of the image are made at
run time, as git on Windows does not check them out as links.
"""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from jochwacht_sbom.cli import main
from jochwacht_sbom.sbom import distro_packages

FIX = Path(__file__).resolve().parent / "fixtures"
DEBIAN = FIX / "debian_bookworm_slim"
ALPINE = FIX / "alpine_minirootfs_3_21_10"


def _link(where: Path, target: str) -> None:
    where.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.symlink(target, where)
    except (OSError, NotImplementedError):
        pytest.skip("no symbolic links on this system")


def _image(tmp_path: Path, fixture: Path, *, os_release: str | None = "../usr/lib/os-release"
           ) -> Path:
    root = tmp_path / "rootfs"
    shutil.copytree(fixture, root, ignore=shutil.ignore_patterns("SOURCE.md"))
    if os_release is not None:
        _link(root / "etc" / "os-release", os_release)
    return root


def _run(root: Path, *args: str) -> tuple[list[dict[str, Any]], str, int]:
    out = root.parent / "bill.json"
    res = CliRunner().invoke(main, [str(root), "--sbom", str(out), *args])
    comps = json.loads(out.read_text(encoding="utf-8"))["components"] if out.exists() else []
    return comps, " ".join(res.output.split()), res.exit_code


def test_bookworm_slim_gives_its_88_packages_with_release_and_source(tmp_path: Path) -> None:
    root = _image(tmp_path, DEBIAN)
    _link(root / "var" / "run", "/run")              # as in the image: out of the tree
    comps, out, code = _run(root)
    assert code == 0, out
    assert len(comps) == 88 and "Found 88 components (deb)" in out
    purls = {c["name"]: c["purl"] for c in comps}
    assert purls["bsdutils"] == ("pkg:deb/debian/bsdutils@1:2.38.1-5+deb12u3?arch=amd64"
                                 "&distro=debian-12&upstream=util-linux")
    assert purls["libc6"].endswith("?arch=amd64&distro=debian-12&upstream=glibc")
    assert purls["adduser"].endswith("?arch=all&distro=debian-12&upstream=adduser")
    assert all("&distro=debian-12&upstream=" in p for p in purls.values())
    assert {c.get("scope", "required") for c in comps} == {"required"}
    assert "Bill incomplete" not in out


def test_alpine_3_21_gives_its_15_packages_with_origin_and_licence(tmp_path: Path) -> None:
    comps, out, code = _run(_image(tmp_path, ALPINE))
    assert code == 0, out
    assert len(comps) == 15 and "Found 15 components (apk)" in out
    by = {c["name"]: c for c in comps}
    assert by["libssl3"]["purl"] == ("pkg:apk/alpine/libssl3@3.3.7-r2?arch=x86_64"
                                     "&distro=alpine-3.21.10&upstream=openssl")
    assert by["musl"]["licenses"] == [{"license": {"id": "MIT"}}]
    assert all("licenses" in c for c in comps)


def test_an_absolute_link_is_taken_from_the_image_not_from_this_machine(
        tmp_path: Path) -> None:
    """#327: etc/os-release -> /usr/lib/os-release names the image's file; the
    machine's own /usr/lib/os-release (Ubuntu on the runner) is never read."""
    comps, _, _ = _run(_image(tmp_path, DEBIAN, os_release="/usr/lib/os-release"))
    assert len(comps) == 88 and all("distro=debian-12&" in c["purl"] for c in comps)


def test_a_link_climbing_out_stays_in_the_image(tmp_path: Path) -> None:
    """``..`` above the image's root stays at the root (as in a chroot): the
    link names no file there; the release comes from usr/lib/os-release (the
    fallback of the os-release specification), else etc/debian_version."""
    root = _image(tmp_path, DEBIAN, os_release="../../../../../../etc/os-release")
    comps, _, _ = _run(root)
    assert all("distro=debian-12&" in c["purl"] for c in comps)
    (root / "usr" / "lib" / "os-release").unlink()
    comps, _, _ = _run(root)
    assert all("distro=debian-12.15&" in c["purl"] for c in comps)


def test_a_folder_link_to_the_machine_is_never_read(tmp_path: Path) -> None:
    """var -> /var in an image without its own var/: the machine's dpkg
    database (any Debian or Ubuntu runner has one) is not the image's."""
    root = tmp_path / "rootfs"
    (root / "etc").mkdir(parents=True)
    _link(root / "var", "/var")
    assert distro_packages.in_image(root, distro_packages.DPKG_STATUS) is None
    comps, out, code = _run(root)
    assert comps == [] and code == 2


def test_an_image_without_a_release_says_its_packages_cannot_be_checked(
        tmp_path: Path) -> None:
    root = _image(tmp_path, DEBIAN, os_release=None)
    (root / "etc" / "debian_version").unlink()
    (root / "usr" / "lib" / "os-release").unlink()
    comps, out, code = _run(root)
    assert code == 0 and len(comps) == 88
    assert not any("distro=" in c["purl"] for c in comps)
    assert ("Bill incomplete: 1 file(s) not read or not understood, what they hold is not "
            "in the bill: etc/os-release (the image names no release: its 88 deb "
            "package(s) carry no distro= and cannot be checked)") in out


def test_only_installed_packages_count(tmp_path: Path) -> None:
    root = tmp_path / "rootfs"
    (root / "var" / "lib" / "dpkg").mkdir(parents=True)
    (root / "etc").mkdir()
    (root / "etc" / "os-release").write_text('ID=debian\nVERSION_ID="12"\n', encoding="utf-8")
    (root / "var" / "lib" / "dpkg" / "status").write_text(
        "Package: kept\nStatus: install ok installed\nVersion: 1.0-1\nArchitecture: amd64\n"
        "Source: kept-src (0.9-1)\nDescription: one\n more text\n\n"
        "Package: gone\nStatus: deinstall ok config-files\nVersion: 2.0-1\n\n"
        "Package: half\nStatus: install reinstreq half-installed\nVersion: 3.0-1\n",
        encoding="utf-8")
    comps, _, _ = _run(root)
    assert [c["purl"] for c in comps] == [
        "pkg:deb/debian/kept@1.0-1?arch=amd64&distro=debian-12&upstream=kept-src"]


def test_a_folder_without_build_system_or_package_list_names_both_and_fails(
        tmp_path: Path) -> None:
    root = tmp_path / "empty"
    root.mkdir()
    (root / "Dockerfile").write_text("FROM debian:bookworm-slim\n", encoding="utf-8")
    comps, out, code = _run(root)
    assert code == 2 and comps == []
    assert "No supported build system found" in out
    assert ("unpacked Debian or Alpine images (the package lists var/lib/dpkg/status, "
            "lib/apk/db/installed)") in out
    assert "docker export <container> | tar -x -C rootfs" in out


def test_the_help_and_the_readme_name_the_images() -> None:
    helped = " ".join(CliRunner().invoke(main, ["--help"]).output.split())
    assert "unpacked Debian or Alpine images" in helped
    readme = " ".join((Path(__file__).resolve().parents[1] / "docs" / "reads.md")
                      .read_text(encoding="utf-8").split())
    assert "**unpacked Debian and Alpine images**: run the tool in the image" in readme
