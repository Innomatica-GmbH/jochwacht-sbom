"""#507: what stands in "default" ships, what stands only in "develop" not."""

from __future__ import annotations

import json
from pathlib import Path

from jochwacht_sbom.sbom.scanner import scan_pipfile_lock


def test_develop_only_is_excluded(tmp_path: Path) -> None:
    f = tmp_path / "Pipfile.lock"
    f.write_text(json.dumps({
        "_meta": {},
        "default": {"requests": {"version": "==2.32.3"}, "Foo_Bar": {"version": "==1.0"}},
        "develop": {"requests": {"version": "==2.32.3"}, "foo-bar": {"version": "==1.0"},
                    "pytest": {"version": "==8.3.4"}, "broken": "x"},
    }), encoding="utf-8")
    deps = scan_pipfile_lock(f)
    assert [(d.name, d.scope) for d in deps] == [
        ("requests", ""), ("Foo_Bar", ""), ("pytest", "excluded")]
    assert deps[2].scope_reason == "Pipfile.lock develop: development only, not shipped"
