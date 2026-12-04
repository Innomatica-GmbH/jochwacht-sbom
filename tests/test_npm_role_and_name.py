"""#318: shipped npm packages stand with the right role and the right name.

neukunde (uptime-kuma, 0.21.1, 03.12.2026): nine shipped packages stood as
``excluded`` because a dev copy of the same version existed elsewhere
(``node_modules/bl/node_modules/buffer`` shipped, another buffer 6.0.3 dev);
overrides to ``npm:useless-module@1.0.0`` stood as ``@azure/identity@1.0.0``;
``string-width-cjs`` stood with its alias as purl. kunde4 (AdGuardHome): a
package shipped in ``client_v2`` and dev in ``client`` stood as excluded;
``node_modules/@typescript/old`` (name typescript) as ``%40typescript/old``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from click.testing import CliRunner

from jochwacht_sbom.cli import main


def _lock(folder: Path, packages: dict[str, dict[str, Any]], **top: Any) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "package-lock.json").write_text(json.dumps(
        {"name": "app", "lockfileVersion": 3, **top,
         "packages": {"": {"name": "app", "version": "1.0.0"}, **packages}}),
        encoding="utf-8")


def _run(proj: Path) -> tuple[list[dict[str, Any]], str]:
    res = CliRunner().invoke(main, [str(proj)])
    assert res.exit_code == 0, res.output
    doc = json.loads((proj / "sbom.cdx.json").read_text(encoding="utf-8"))
    return doc["components"], " ".join(res.output.split())


def _scope(comp: dict[str, Any]) -> str:
    return str(comp.get("scope", "required"))


def test_a_shipped_copy_wins_over_a_dev_copy_of_the_same_version(tmp_path: Path) -> None:
    proj = tmp_path / "kuma"
    _lock(proj, {
        "node_modules/bl": {"version": "4.1.0"},
        "node_modules/bl/node_modules/buffer": {"version": "6.0.3"},
        "node_modules/eslint": {"version": "8.0.0", "dev": True},
        "node_modules/eslint/node_modules/buffer": {"version": "6.0.3", "dev": True},
        "node_modules/glob/node_modules/minimatch": {"version": "3.1.5", "dev": True},
        "node_modules/x/node_modules/minimatch": {"version": "3.1.5"},
        "node_modules/typescript": {"version": "5.4.0", "dev": True},
    })
    comps, out = _run(proj)
    by = {(c["name"], c["version"]): c for c in comps}
    assert _scope(by[("buffer", "6.0.3")]) == "required"
    assert _scope(by[("minimatch", "3.1.5")]) == "required"
    assert _scope(by[("eslint", "8.0.0")]) == "excluded"       # dev only stays dev
    assert _scope(by[("typescript", "5.4.0")]) == "excluded"
    # buffer: the shipped copy comes first; minimatch: the dev copy first, raised
    assert "1 component(s) ship in one place and are dev or test material in another" in out


def test_shipped_in_one_lockfile_dev_in_another_stays_shipped(tmp_path: Path) -> None:
    proj = tmp_path / "adguard"
    _lock(proj / "client", {"node_modules/tslib": {"version": "2.8.1", "dev": True}})
    _lock(proj / "client_v2", {"node_modules/tslib": {"version": "2.8.1"}})
    comps, _ = _run(proj)
    tslib = [c for c in comps if c["name"] == "tslib"]
    assert [_scope(c) for c in tslib] == ["required"]


def test_an_override_names_the_real_package(tmp_path: Path) -> None:
    proj = tmp_path / "kuma"
    _lock(proj, {"node_modules/@azure/identity": {"name": "useless-module",
                                                    "version": "1.0.0"}},
          overrides={"@azure/identity": "npm:useless-module@1.0.0"})
    comps, out = _run(proj)
    assert [(c["name"], c["purl"]) for c in comps] == [
        ("useless-module", "pkg:npm/useless-module@1.0.0")]
    props = {p["name"]: p["value"] for p in comps[0]["properties"]}
    assert props["jochwacht:npm-alias"] == "@azure/identity"
    assert "@azure/identity@1.0.0" not in json.dumps(comps)
    assert "1 npm lockfile entr(y/ies) under another name" in out


def test_an_alias_has_the_purl_of_the_real_package(tmp_path: Path) -> None:
    proj = tmp_path / "cjs"
    _lock(proj, {
        "node_modules/string-width-cjs": {"name": "string-width", "version": "4.2.3"},
        "node_modules/strip-ansi-cjs": {"name": "strip-ansi", "version": "6.0.1"},
        "node_modules/wrap-ansi-cjs": {"name": "wrap-ansi", "version": "7.0.0"},
        "node_modules/@typescript/old": {"name": "typescript", "version": "6.0.3"},
    })
    comps, out = _run(proj)
    assert "4 npm lockfile entr(y/ies) under another name" in out
    assert sorted(c["purl"] for c in comps) == [
        "pkg:npm/string-width@4.2.3", "pkg:npm/strip-ansi@6.0.1",
        "pkg:npm/typescript@6.0.3", "pkg:npm/wrap-ansi@7.0.0"]


def test_an_alias_beside_the_real_package_is_one_component(tmp_path: Path) -> None:
    proj = tmp_path / "both"
    _lock(proj, {
        "node_modules/string-width": {"version": "4.2.3"},
        "node_modules/string-width-cjs": {"name": "string-width", "version": "4.2.3"},
    })
    comps, _ = _run(proj)
    assert len(comps) == 1
    assert not any(p["name"] == "jochwacht:npm-alias" for p in comps[0].get("properties", []))


def test_a_v1_lockfile_alias(tmp_path: Path) -> None:
    proj = tmp_path / "v1"
    proj.mkdir()
    (proj / "package-lock.json").write_text(json.dumps({
        "name": "app", "lockfileVersion": 1, "dependencies": {
            "string-width-cjs": {"version": "npm:string-width@4.2.3"},
            "@azure/identity": {"version": "npm:useless-module@1.0.0"}}}), encoding="utf-8")
    comps, _ = _run(proj)
    assert sorted(c["purl"] for c in comps) == [
        "pkg:npm/string-width@4.2.3", "pkg:npm/useless-module@1.0.0"]


def test_three_overrides_to_one_package_are_one_component(tmp_path: Path) -> None:
    """uptime-kuma: @azure/identity, @azure/keyvault-keys and
    @aws-sdk/credential-providers are all overridden to useless-module."""
    proj = tmp_path / "kuma"
    _lock(proj, {f"node_modules/{n}": {"name": "useless-module", "version": "1.0.0"}
                 for n in ("@aws-sdk/credential-providers", "@azure/identity",
                           "@azure/keyvault-keys")})
    comps, out = _run(proj)
    assert [c["purl"] for c in comps] == ["pkg:npm/useless-module@1.0.0"]
    props = {p["name"]: p["value"] for p in comps[0]["properties"]}
    assert props["jochwacht:npm-alias"] == (
        "@aws-sdk/credential-providers, @azure/identity, @azure/keyvault-keys")
    assert "3 npm lockfile entr(y/ies) under another name" in out
