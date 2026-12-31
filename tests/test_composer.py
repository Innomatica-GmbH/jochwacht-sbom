"""#372: PHP projects — the collector reads composer.lock.

kunde5 (LibreNMS, 0.21.1, 03.12.2026): composer.lock with 125 + 70 packages
gave only "Not read (no reader yet): composer (2)"; the bill looked complete
without the main part of the software. Decision of the coordination
(04.12.2026): licence and dist.shasum as the lockfile states them.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from jochwacht_sbom.cli import main
from jochwacht_sbom.sbom.scanner import COMPOSER_LOCK_MISSING

SHA1 = "8f6b8c0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f60"


def _pkg(name: str, version: str, licence: Any = ("MIT",), shasum: str = "") -> dict[str, Any]:
    return {"name": name, "version": version, "license": list(licence),
            "dist": {"type": "zip", "url": "https://x.test/z", "reference": "abc",
                     "shasum": shasum}}


def _project(tmp_path: Path, n_required: int = 3, n_dev: int = 2) -> Path:
    proj = tmp_path / "librenms"
    proj.mkdir()
    packages = [_pkg("laravel/framework", "v10.48.4", shasum=SHA1),
                _pkg("Symfony/Console", "v6.4.4", ("MIT", "GPL-2.0-only")),
                _pkg("phpmailer/phpmailer", "6.9.1", ("LGPL-2.1-only",))]
    packages += [_pkg(f"vendor/req{i}", f"1.{i}.0") for i in range(n_required - 3)]
    dev = [_pkg("phpunit/phpunit", "10.5.11", ("BSD-3-Clause",)),
           _pkg("mockery/mockery", "dev-main", ())]
    dev += [_pkg(f"vendor/dev{i}", f"2.{i}.0") for i in range(n_dev - 2)]
    (proj / "composer.lock").write_text(json.dumps(
        {"_readme": ["x"], "content-hash": "h", "packages": packages,
         "packages-dev": dev}), encoding="utf-8")
    (proj / "composer.json").write_text(json.dumps(
        {"require": {"php": "^8.2", "ext-json": "*", "laravel/framework": "^10.0"}}),
        encoding="utf-8")
    # what composer install leaves: vendor/ is not the project
    (proj / "vendor" / "laravel" / "framework").mkdir(parents=True)
    (proj / "vendor" / "laravel" / "framework" / "composer.json").write_text(
        json.dumps({"require": {"evil/x": "1.0"}}), encoding="utf-8")
    return proj


def _bill(proj: Path) -> tuple[list[dict[str, Any]], str]:
    res = CliRunner().invoke(main, [str(proj)])
    assert res.exit_code == 0, res.output
    doc = json.loads((proj / "sbom.cdx.json").read_text(encoding="utf-8"))
    return doc["components"], " ".join(res.output.split())


def test_packages_ship_and_packages_dev_are_excluded(tmp_path: Path) -> None:
    comps, out = _bill(_project(tmp_path, n_required=125, n_dev=70))
    scopes = [c.get("scope", "required") for c in comps if c["purl"].startswith("pkg:composer/")]
    assert scopes.count("required") == 125 and scopes.count("excluded") == 70
    assert "no reader yet" not in out and "evil" not in json.dumps(comps)


def test_purl_licence_and_checksum(tmp_path: Path) -> None:
    comps, _ = _bill(_project(tmp_path))
    by = {c["name"]: c for c in comps}
    laravel = by["laravel/framework"]
    assert (laravel["version"], laravel["purl"]) == (
        "10.48.4", "pkg:composer/laravel/framework@10.48.4")
    assert laravel["licenses"] == [{"license": {"id": "MIT"}}]
    assert laravel["hashes"] == [{"alg": "SHA-1", "content": SHA1}]
    assert by["symfony/console"]["purl"] == "pkg:composer/symfony/console@6.4.4"
    assert by["symfony/console"]["licenses"] == [{"expression": "MIT OR GPL-2.0-only"}]
    assert "hashes" not in by["phpmailer/phpmailer"]          # shasum "" states none
    assert by["mockery/mockery"]["version"] == "dev-main"
    assert "licenses" not in by["mockery/mockery"]


def test_without_lockfile_the_requirements_are_marked(tmp_path: Path) -> None:
    proj = tmp_path / "app"
    proj.mkdir()
    (proj / "composer.json").write_text(json.dumps({
        "require": {"php": ">=8.1", "ext-mbstring": "*", "monolog/monolog": "^3.0"},
        "require-dev": {"phpunit/phpunit": "^10"}}), encoding="utf-8")
    comps, out = _bill(proj)
    by = {c["name"]: c for c in comps}
    assert sorted(by) == ["monolog/monolog", "phpunit/phpunit"]
    monolog = by["monolog/monolog"]
    assert "version" not in monolog and monolog["purl"] == "pkg:composer/monolog/monolog"
    props = {p["name"]: p["value"] for p in monolog["properties"]}
    assert props["jochwacht:declared-range"] == "^3.0"
    assert props["jochwacht:version-unresolved"].startswith("composer.json requirement")
    assert by["phpunit/phpunit"]["scope"] == "excluded"
    assert out.endswith("PHP: " + " ".join(COMPOSER_LOCK_MISSING.split()))


def test_the_bill_is_valid_cyclonedx(tmp_path: Path) -> None:
    pytest.importorskip("cyclonedx.validation.json")
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator

    proj = _project(tmp_path)
    _bill(proj)
    raw = (proj / "sbom.cdx.json").read_text(encoding="utf-8")
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(raw) is None


def test_the_readme_and_the_empty_bill_name_php() -> None:
    readme = " ".join((Path(__file__).resolve().parents[1] / "docs" / "reads.md")
                      .read_text(encoding="utf-8").split())
    assert "Maven/Gradle, PHP (`composer.lock`), Meson" in readme
    from jochwacht_sbom import cli
    assert "Maven/Gradle, PHP (composer), Alire" in Path(cli.__file__).read_text(encoding="utf-8")
