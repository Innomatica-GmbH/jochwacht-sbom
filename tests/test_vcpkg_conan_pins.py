"""#355: pinned versions from vcpkg and Conan reach the bill.

kunde5 (03.12.2026): a vcpkg.json with ``overrides`` (openssl version-string
1.0.1f, port-version 3; zlib 1.2.11, port-version 13) gave ``pkg:vcpkg/openssl``
and ``pkg:vcpkg/zlib`` without a version, and ``version>=`` stood as if it were
the built version. A conan.lock with ``zlib/1.2.11@conan/stable#rrev`` gave the
version ``1.2.11@conan/stable`` and an invalid purl, and together with
conanfile.txt zlib stood there twice.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from jochwacht_sbom.cli import main
from jochwacht_sbom.sbom.scanner import conan_dependency, scan_conan_lock, scan_vcpkg_json

RRV = "fd96b2c4dc1e3a6ed3c1f7b8e1d2a3b4"


def _bill(proj: Path) -> dict[str, Any]:
    res = CliRunner().invoke(main, [str(proj)])
    assert res.exit_code == 0, res.output
    doc: dict[str, Any] = json.loads((proj / "sbom.cdx.json").read_text(encoding="utf-8"))
    return doc


def _props(comp: dict[str, Any]) -> dict[str, str]:
    return {p["name"]: p["value"] for p in comp.get("properties", [])}


def _vcpkg(tmp_path: Path, manifest: dict[str, Any]) -> Path:
    proj = tmp_path / "mqtt"
    proj.mkdir()
    (proj / "vcpkg.json").write_text(json.dumps(manifest), encoding="utf-8")
    return proj


KUNDE5 = {
    "name": "mqtt-broker", "version-string": "1.0.0",
    "dependencies": ["openssl", {"name": "zlib", "version>=": "1.2.13"}, "cjson",
                     {"name": "sqlite3", "version>=": "3.39.0"}],
    "builtin-baseline": "3426db05b996481ca31e95fff3734cf23e0f51bc",
    "overrides": [{"name": "openssl", "version-string": "1.0.1f", "port-version": 3},
                  {"name": "zlib", "version": "1.2.11", "port-version": 13}],
}


def test_an_override_pins_the_version_and_the_port_version_stands_apart(
        tmp_path: Path) -> None:
    by_name = {c["name"]: c for c in _bill(_vcpkg(tmp_path, KUNDE5))["components"]}
    openssl, zlib = by_name["openssl"], by_name["zlib"]
    assert (openssl["version"], openssl["purl"]) == ("1.0.1f", "pkg:vcpkg/openssl@1.0.1f")
    assert (zlib["version"], zlib["purl"]) == ("1.2.11", "pkg:vcpkg/zlib@1.2.11")
    # the override wins over "version>=": 1.2.13 is nowhere a version
    assert "1.2.13" not in json.dumps(zlib)
    assert _props(openssl)["jochwacht:vcpkg-port-version"] == "3"
    assert _props(zlib)["jochwacht:vcpkg-port-version"] == "13"
    assert "#" not in openssl["version"] + zlib["version"]


def test_version_floor_is_no_version(tmp_path: Path) -> None:
    by_name = {c["name"]: c for c in _bill(_vcpkg(tmp_path, KUNDE5))["components"]}
    sqlite = by_name["sqlite3"]
    assert "version" not in sqlite and sqlite["purl"] == "pkg:vcpkg/sqlite3"
    assert _props(sqlite)["jochwacht:declared-range"] == ">=3.39.0"
    assert "version" not in by_name["cjson"]


def test_an_override_without_a_dependency_is_listed_as_optional() -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "vcpkg.json"
        path.write_text(json.dumps({"dependencies": ["curl"], "overrides": [
            {"name": "openssl", "version": "3.0.13"}]}), encoding="utf-8")
        deps = {dep.name: dep for dep in scan_vcpkg_json(path)}
    assert deps["openssl"].version == "3.0.13" and deps["openssl"].scope == "optional"
    assert "overrides" in deps["openssl"].properties["vcpkg-pinned-by"]
    assert deps["curl"].scope == ""


@pytest.mark.parametrize(("ref", "version", "purl"), [
    (f"zlib/1.2.11@conan/stable#{RRV}",
     "1.2.11", f"pkg:conan/zlib@1.2.11?channel=stable&rrev={RRV}&user=conan"),
    (f"zlib/1.3.1#{RRV}%1700000000.123", "1.3.1", f"pkg:conan/zlib@1.3.1?rrev={RRV}"),
    ("zlib/1.2.11@_/_", "1.2.11", "pkg:conan/zlib@1.2.11"),
    ("zlib/1.2.11@conan/stable", "1.2.11",
     "pkg:conan/zlib@1.2.11?channel=stable&user=conan"),
    ("openssl/1.1.1k", "1.1.1k", "pkg:conan/openssl@1.1.1k"),
])
def test_a_conan_reference(ref: str, version: str, purl: str) -> None:
    dep = conan_dependency(ref)
    assert dep is not None and (dep.name, dep.version, dep.purl) == ("zlib" if ref.startswith(
        "zlib") else "openssl", version, purl)


def test_a_conan_range_is_never_a_purl_version() -> None:
    dep = conan_dependency("zlib/[>=1.2 <2]")
    assert dep is not None and dep.purl == "pkg:conan/zlib"


def test_conan_lock_0_5_with_user_channel(tmp_path: Path) -> None:
    lock = tmp_path / "conan.lock"
    lock.write_text(json.dumps({"version": "0.5", "requires": [
        f"zlib/1.2.11@conan/stable#{RRV}%1700000000.0"], "build_requires": [
        f"cmake/3.27.0#{RRV}%1700000000.0"]}), encoding="utf-8")
    deps = scan_conan_lock(lock)
    assert [(d.name, d.version) for d in deps] == [("zlib", "1.2.11"), ("cmake", "3.27.0")]


def test_lock_and_conanfile_together_give_zlib_once(tmp_path: Path) -> None:
    proj = tmp_path / "c"
    proj.mkdir()
    (proj / "conan.lock").write_text(json.dumps({"version": "0.5", "requires": [
        f"zlib/1.2.11@conan/stable#{RRV}%1700000000.0"]}), encoding="utf-8")
    (proj / "conanfile.txt").write_text(
        "# the project\n[requires]\nzlib/1.2.11@conan/stable\n\n[generators]\nCMakeDeps\n",
        encoding="utf-8")
    zlibs = [c for c in _bill(proj)["components"] if c["name"] == "zlib"]
    assert len(zlibs) == 1, zlibs
    assert zlibs[0]["version"] == "1.2.11"
    # the lock is read first and carries the revision
    assert zlibs[0]["purl"] == f"pkg:conan/zlib@1.2.11?channel=stable&rrev={RRV}&user=conan"


def test_the_bill_is_valid_cyclonedx(tmp_path: Path) -> None:
    pytest.importorskip("cyclonedx.validation.json")
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator

    proj = _vcpkg(tmp_path, KUNDE5)
    (proj / "conan.lock").write_text(json.dumps({"version": "0.5", "requires": [
        f"zlib/1.2.11@conan/stable#{RRV}"]}), encoding="utf-8")
    doc = _bill(proj)
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(doc)) is None
