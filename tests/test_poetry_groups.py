"""#506: the groups (Poetry 2) or the category (Poetry < 1.5) of a package."""

from __future__ import annotations

from pathlib import Path

from jochwacht_sbom.sbom.scanner import scan_poetry_lock


def _scopes(tmp_path: Path, body: str) -> dict[str, tuple[str, str]]:
    f = tmp_path / "poetry.lock"
    f.write_text(body, encoding="utf-8")
    return {d.name: (d.scope, d.scope_reason) for d in scan_poetry_lock(f)}


def test_groups(tmp_path: Path) -> None:
    assert _scopes(tmp_path, """
[[package]]
name = "a"
version = "1"
groups = ["main", "dev"]

[[package]]
name = "b"
version = "1"
groups = ["dev"]

[[package]]
name = "c"
version = "1"
""") == {"a": ("", ""),
         "b": ("excluded", "poetry.lock group dev: development only, not shipped"),
         "c": ("", "")}                     # no group named: nothing to judge by


def test_legacy_category(tmp_path: Path) -> None:
    assert _scopes(tmp_path, """
[[package]]
name = "a"
version = "1"
category = "main"

[[package]]
name = "b"
version = "1"
category = "dev"
""") == {"a": ("", ""),
         "b": ("excluded", "poetry.lock group dev: development only, not shipped")}


def test_an_extra_is_optional(tmp_path: Path) -> None:
    f = tmp_path / "poetry.lock"
    f.write_text("""
[[package]]
name = "Tree_Sitter"
version = "1"
groups = ["main"]
optional = true

[[package]]
name = "lone"
version = "1"
groups = ["main"]
optional = true

[extras]
syntax = ["tree-sitter (>=0.23)"]
""", encoding="utf-8")
    d = {x.name: (x.scope, x.condition) for x in scan_poetry_lock(f)}
    assert d == {"Tree_Sitter": ("optional", "poetry.lock: extra syntax"),
                 "lone": ("optional", "poetry.lock: optional = true (an extra)")}
