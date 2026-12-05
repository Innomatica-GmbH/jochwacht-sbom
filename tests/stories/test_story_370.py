"""story(370): unpacked Debian and Alpine images — the installed packages.

The real case: debian:bookworm-slim (88 packages) and the Alpine minirootfs
3.21.10 (15 packages), exported unchanged (fixtures, SOURCE.md); kunde4 and
kunde5 got "No supported build system found" for both (03.12.2026).
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX, scope, valid_cyclonedx

pytestmark = pytest.mark.story(370)


def _image(tmp_path: Path, fixture: str) -> Path:
    root = tmp_path / "rootfs"
    shutil.copytree(FIX / fixture, root, ignore=shutil.ignore_patterns("SOURCE.md"))
    # as in the images; git on Windows checks links out as files
    os.symlink("../usr/lib/os-release", root / "etc" / "os-release")
    return root


@pytest.mark.skipif(not hasattr(os, "symlink") or os.name == "nt",
                    reason="the image's links need POSIX links")
def test_bookworm_slim_88_packages_and_the_link_to_run_stays_inside(
        tmp_path: Path, bill: Any) -> None:
    root = _image(tmp_path, "debian_bookworm_slim")
    os.symlink("/run", root / "var" / "run")          # out of the tree, as in the image
    b = bill(root)
    assert b.exit_code == 0, b.output
    deb = b.of("pkg:deb/debian/")
    assert len(deb) == len(b.components) == 88
    assert all("&distro=debian-12&upstream=" in c["purl"] for c in deb)
    assert {scope(c) for c in deb} == {"required"}
    valid_cyclonedx(b.doc)


@pytest.mark.skipif(not hasattr(os, "symlink") or os.name == "nt",
                    reason="the image's links need POSIX links")
def test_alpine_minirootfs_15_packages_with_origin(tmp_path: Path, bill: Any) -> None:
    b = bill(_image(tmp_path, "alpine_minirootfs_3_21_10"))
    assert b.exit_code == 0, b.output
    apk = b.of("pkg:apk/alpine/")
    assert len(apk) == len(b.components) == 15
    assert all("&distro=alpine-3.21.10&upstream=" in c["purl"] for c in apk)
    valid_cyclonedx(b.doc)


def test_without_build_system_and_package_list_the_run_fails_and_says_what_it_looks_for(
        tmp_path: Path, bill: Any) -> None:
    root = tmp_path / "empty"
    root.mkdir()
    (root / "Dockerfile").write_text("FROM debian:bookworm-slim\n", encoding="utf-8")
    b = bill(root)
    assert b.exit_code != 0 and not b.components
    assert ("unpacked Debian or Alpine images (the package lists var/lib/dpkg/status, "
            "lib/apk/db/installed)") in b.output


def test_the_help_names_the_images(bill: Any) -> None:
    from click.testing import CliRunner

    from jochwacht_sbom.cli import main

    out = " ".join(CliRunner().invoke(main, ["--help"]).output.split())
    assert "unpacked Debian or Alpine images" in out
