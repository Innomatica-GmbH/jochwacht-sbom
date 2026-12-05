"""#491: the internal yarn graph — Classic and Berry, workspaces, what
cannot be told apart. The story runs on wallabag (yarn v1)."""

from __future__ import annotations

import json
from pathlib import Path

from jochwacht_sbom.core import tree
from jochwacht_sbom.sbom.scanner import scan_yarn_lock
from jochwacht_sbom.sbom.yarn_scopes import DEV_REASON

CLASSIC = '''# yarn lockfile v1


app-lib@^1.0.0:
  version "1.0.0"
  dependencies:
    shared "^2.0.0"

bundler@^5.0.0:
  version "5.1.0"
  dependencies:
    shared "^2.0.0"
    loader "~3.0.0"

loader@~3.0.0:
  version "3.0.4"

shared@^2.0.0:
  version "2.1.0"
'''

BERRY = '''__metadata:
  version: 8
  cacheKey: 10c0

"app-lib@npm:^1.0.0":
  version: 1.0.0
  resolution: "app-lib@npm:1.0.0"
  dependencies:
    shared: "npm:^2.0.0"
  languageName: node
  linkType: hard

"bundler@npm:^5.0.0":
  version: 5.1.0
  resolution: "bundler@npm:5.1.0"
  dependencies:
    loader: "npm:~3.0.0"
    shared: "npm:^2.0.0"
  peerDependencies:
    app-lib: "*"
  languageName: node
  linkType: hard

"loader@npm:~3.0.0":
  version: 3.0.4
  resolution: "loader@npm:3.0.4"
  languageName: node
  linkType: hard

"shared@npm:^2.0.0":
  version: 2.1.0
  resolution: "shared@npm:2.1.0"
  languageName: node
  linkType: hard

"root@workspace:.":
  version: 0.0.0-use.local
  resolution: "root@workspace:."
  languageName: unknown
  linkType: soft
'''

PACKAGE = {"name": "root", "dependencies": {"app-lib": "^1.0.0"},
           "devDependencies": {"bundler": "^5.0.0"}}


def _scopes(tmp_path: Path, lock: str, package: dict | None = PACKAGE) -> dict[str, str]:
    (tmp_path / "yarn.lock").write_text(lock, encoding="utf-8")
    if package is not None:
        (tmp_path / "package.json").write_text(json.dumps(package), encoding="utf-8")
    return {d.name: d.scope or "required" for d in scan_yarn_lock(tmp_path / "yarn.lock")}


def test_classic(tmp_path: Path) -> None:
    # shared ships (app-lib needs it) even though the bundler needs it too
    assert _scopes(tmp_path, CLASSIC) == {"app-lib": "required", "bundler": "excluded",
                                          "loader": "excluded", "shared": "required"}


def test_berry(tmp_path: Path) -> None:
    # a peer dependency is not followed; the workspace entry is no package
    assert _scopes(tmp_path, BERRY) == {"app-lib": "required", "bundler": "excluded",
                                        "loader": "excluded", "shared": "required"}


def test_the_reason(tmp_path: Path) -> None:
    (tmp_path / "yarn.lock").write_text(CLASSIC, encoding="utf-8")
    (tmp_path / "package.json").write_text(json.dumps(PACKAGE), encoding="utf-8")
    deps = {d.name: d for d in scan_yarn_lock(tmp_path / "yarn.lock")}
    assert deps["bundler"].scope_reason == DEV_REASON
    assert deps["shared"].scope_reason == ""


def test_a_workspace_ships_its_dependencies(tmp_path: Path) -> None:
    root = {"name": "root", "private": True, "workspaces": ["packages/*"],
            "devDependencies": {"bundler": "^5.0.0"}}
    (tmp_path / "packages" / "web").mkdir(parents=True)
    (tmp_path / "packages" / "web" / "package.json").write_text(
        json.dumps({"name": "web", "dependencies": {"app-lib": "^1.0.0"}}), encoding="utf-8")
    assert _scopes(tmp_path, CLASSIC, root)["app-lib"] == "required"


def test_a_workspace_in_test_material_ships_nothing(tmp_path: Path) -> None:
    root = {"name": "root", "workspaces": ["tests/*"], "devDependencies": {}}
    (tmp_path / "tests" / "e2e").mkdir(parents=True)
    (tmp_path / "tests" / "e2e" / "package.json").write_text(
        json.dumps({"name": "e2e", "dependencies": {"app-lib": "^1.0.0"}}), encoding="utf-8")
    assert _scopes(tmp_path, CLASSIC, root)["app-lib"] == "excluded"


def test_what_no_root_reaches_stays_shipped(tmp_path: Path) -> None:
    # a range the lockfile does not hold proves nothing: only dev-only is excluded
    package = {"dependencies": {"app-lib": "^9.0.0"}, "devDependencies": {}}
    assert set(_scopes(tmp_path, CLASSIC, package).values()) == {"required"}


def test_without_package_json_it_is_named(tmp_path: Path) -> None:
    tree.reset_unreadable()
    scopes = _scopes(tmp_path, CLASSIC, None)
    assert set(scopes.values()) == {"required"}
    assert tree.lock_unscoped() == [(tmp_path / "yarn.lock", "no package.json beside it")]
    tree.reset_unreadable()
