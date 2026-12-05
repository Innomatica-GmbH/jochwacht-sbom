"""#497: a feature on by default is built; its dependencies are required."""

from __future__ import annotations

import json
from pathlib import Path

from jochwacht_sbom.sbom.scanner import scan_vcpkg_json


def test_default_and_other_features(tmp_path: Path) -> None:
    # no well-known project with a top-level default-features was found
    # (05.12.2026), so this path is checked here
    f = tmp_path / "vcpkg.json"
    f.write_text(json.dumps({
        "name": "app",
        "dependencies": ["fmt"],
        "default-features": ["ssl"],
        "features": {
            "ssl": {"dependencies": ["openssl", "fmt"]},
            "gui": {"dependencies": [{"name": "qtbase", "version>=": "6.5"},
                                     {"name": "app", "features": ["ssl"]}, "openssl"]},
        },
    }), encoding="utf-8")
    deps = {d.name: d for d in scan_vcpkg_json(f)}
    assert set(deps) == {"fmt", "openssl", "qtbase"}        # not the port itself
    assert (deps["openssl"].scope, deps["openssl"].condition) == ("", "")
    assert deps["openssl"].properties["vcpkg-feature"] == "ssl"
    assert (deps["qtbase"].scope, deps["qtbase"].condition, deps["qtbase"].declared_range) == \
        ("optional", "vcpkg.json: feature gui", ">=6.5")
    assert "vcpkg-feature" not in deps["fmt"].properties    # direct wins
