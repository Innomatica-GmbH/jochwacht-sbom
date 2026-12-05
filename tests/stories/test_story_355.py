"""story(355): pinned versions from vcpkg and Conan reach the bill.

The real case is kunde5's (03.12.2026), with the values the ticket names:
vcpkg.json overrides openssl version-string 1.0.1f port-version 3 and zlib
1.2.11 port-version 13; conan.lock 0.5 with ``zlib/1.2.11@conan/stable#rrev``
beside a conanfile.txt. kunde5's files themselves are not on this machine.
The sandbox half of the ticket (upload, openssl 1.0.1f in the version) is
not part of the tool's story.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from storykit import props, valid_cyclonedx

pytestmark = pytest.mark.story(355)

RREV = "fd96b2c4dc1e3a6ed3c1f7b8e1d2a3b4"


def test_vcpkg_overrides_pin_and_the_port_version_stands_apart(
        tmp_path: Path, bill: Any) -> None:
    proj = tmp_path / "mqtt"
    proj.mkdir()
    (proj / "vcpkg.json").write_text(json.dumps({
        "name": "mqtt-gw", "version": "1.0.0",
        "dependencies": [{"name": "openssl", "version>=": "3.0.0"}, "zlib", "cjson"],
        "overrides": [{"name": "openssl", "version-string": "1.0.1f", "port-version": 3},
                      {"name": "zlib", "version": "1.2.11", "port-version": 13}],
        "builtin-baseline": "a1b2c3d4"}), encoding="utf-8")
    b = bill(proj)
    by = {c["name"]: c for c in b.components}
    assert by["openssl"]["purl"] == "pkg:vcpkg/openssl@1.0.1f"
    assert by["zlib"]["purl"] == "pkg:vcpkg/zlib@1.2.11"
    assert (by["openssl"]["version"], by["zlib"]["version"]) == ("1.0.1f", "1.2.11")
    assert props(by["openssl"])["jochwacht:vcpkg-port-version"] == "3"
    assert props(by["zlib"])["jochwacht:vcpkg-port-version"] == "13"
    valid_cyclonedx(b.doc)


def test_a_version_floor_alone_is_no_pinned_version(tmp_path: Path, bill: Any) -> None:
    proj = tmp_path / "p"
    proj.mkdir()
    (proj / "vcpkg.json").write_text(json.dumps({
        "name": "p", "dependencies": [{"name": "openssl", "version>=": "3.0.0"}]}),
        encoding="utf-8")
    openssl = next(c for c in bill(proj).components if c["name"] == "openssl")
    assert "version" not in openssl and openssl["purl"] == "pkg:vcpkg/openssl"
    assert props(openssl)["jochwacht:declared-range"] == ">=3.0.0"


def test_conan_lock_with_user_channel_beside_conanfile_gives_zlib_once(
        tmp_path: Path, bill: Any) -> None:
    proj = tmp_path / "gw"
    proj.mkdir()
    (proj / "conanfile.txt").write_text("[requires]\nzlib/1.2.11@conan/stable\n",
                                        encoding="utf-8")
    (proj / "conan.lock").write_text(json.dumps({
        "version": "0.5",
        "requires": [f"zlib/1.2.11@conan/stable#{RREV}%1700000000.0"]}), encoding="utf-8")
    b = bill(proj)
    zlib = [c for c in b.components if c["name"] == "zlib"]
    assert len(zlib) == 1
    assert zlib[0]["version"] == "1.2.11"
    assert zlib[0]["purl"] == (
        f"pkg:conan/zlib@1.2.11?channel=stable&rrev={RREV}&user=conan")
    valid_cyclonedx(b.doc)
