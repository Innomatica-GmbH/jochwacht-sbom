"""story(372): PHP — the collector reads composer.lock.

The real case: LibreNMS at f1dee8c (kunde5, 03.12.2026: 125 + 70 packages,
then only "Not read (no reader yet): composer (2)").
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX, props, scope, valid_cyclonedx

pytestmark = pytest.mark.story(372)

LIBRENMS = FIX / "librenms_f1dee8c"


def test_librenms_125_shipped_70_excluded_with_purl_and_licence(
        tmp_path: Path, bill: Any) -> None:
    proj = tmp_path / "librenms"
    shutil.copytree(LIBRENMS, proj, ignore=shutil.ignore_patterns("SOURCE.md"))
    lock = json.loads((LIBRENMS / "composer.lock").read_text(encoding="utf-8"))
    b = bill(proj)
    assert b.exit_code == 0, b.output
    php = b.of("pkg:composer/")
    shipped = [c for c in php if scope(c) == "required"]
    dev = [c for c in php if scope(c) == "excluded"]
    assert (len(shipped), len(dev)) == (125, 70)
    first = lock["packages"][0]
    comp = next(c for c in php if c["name"] == first["name"])
    assert comp["purl"] == f"pkg:composer/{first['name']}@{first['version'].lstrip('v')}"
    assert not any("@v" in c["purl"] for c in php)
    assert all(c.get("licenses") for c in php)
    # LibreNMS states no dist.shasum: no checksum is invented
    assert not any((p.get("dist") or {}).get("shasum")
                   for p in lock["packages"] + lock["packages-dev"])
    assert not any(c.get("hashes") for c in php)
    assert "no reader" not in b.output and "Bill incomplete" not in b.output
    valid_cyclonedx(b.doc)


def test_a_dist_shasum_becomes_the_sha1_checksum(tmp_path: Path, bill: Any) -> None:
    proj = tmp_path / "p"
    proj.mkdir()
    lock = json.loads((LIBRENMS / "composer.lock").read_text(encoding="utf-8"))
    pkg = dict(lock["packages"][0])
    pkg["dist"] = {**pkg["dist"], "shasum": "8f6b8c0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f60"}
    lock["packages"], lock["packages-dev"] = [pkg], []
    (proj / "composer.lock").write_text(json.dumps(lock), encoding="utf-8")
    comp = bill(proj).of("pkg:composer/")[0]
    assert comp["hashes"] == [{"alg": "SHA-1",
                               "content": "8f6b8c0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f60"}]


def test_composer_json_alone_is_unresolved_and_said(tmp_path: Path, bill: Any) -> None:
    proj = tmp_path / "p"
    proj.mkdir()
    shutil.copy(LIBRENMS / "composer.json", proj / "composer.json")
    b = bill(proj)
    php = b.of("pkg:composer/")
    manifest = json.loads((LIBRENMS / "composer.json").read_text(encoding="utf-8"))
    # platform requirements (php, ext-*) are no packages
    req = {n for n in manifest["require"] if "/" in n}
    dev = {n for n in manifest["require-dev"] if "/" in n}
    assert {c["name"] for c in php if scope(c) == "required"} == req and len(req) == 27
    assert {c["name"] for c in php if scope(c) == "excluded"} == dev and len(dev) == 18
    assert not any(c.get("version") for c in php)
    assert all(props(c)["jochwacht:version-unresolved"]
               == "composer.json requirement; composer.lock missing" for c in php)
    assert b.last_line == (
        "PHP: composer.lock missing: the PHP part of the bill holds the requirements of "
        "composer.json without versions. Commit composer.lock (composer install writes "
        "it) and scan again.")
