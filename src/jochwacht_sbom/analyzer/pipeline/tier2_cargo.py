"""Tier 2 — Cargo.toml (Rust), read with tomllib.

A requirement in Cargo.toml is no version (#698, measured
08.12.2026 on flatbuffers: ``serde = "1.0"`` stood as version 1.0): Cargo
reads a bare ``1.0`` as the caret range ``^1.0``. Only ``=1.2.3`` names one
version; everything else is the declared range, the version comes from
Cargo.lock. Moved out of tier2_structured.py (ADR 0001).
"""

from __future__ import annotations

import re
import tomllib
from typing import TYPE_CHECKING

from jochwacht_sbom.analyzer.models import BuildFileDependency
from jochwacht_sbom.analyzer.pipeline.base import ScanResult

if TYPE_CHECKING:
    from pathlib import Path

_TIER = 2
_CONFIDENCE = 0.90
_BARE = re.compile(r"\d[\w.+-]*")
_EXACT = re.compile(r"=\s*(\d[\w.+-]*)")


def _is_local_crate(spec: dict[str, object], manifest: Path, dep_name: str) -> bool:
    """True when a ``path = "..."`` dependency points at a crate INSIDE the
    customer's own tree (a workspace member).

    A multi-crate repository writes ``grep = { version = "0.4.1", path =
    "crates/grep" }``: the version is what gets published to crates.io, the
    path is what this build actually uses. Measured on ripgrep (15.09.2026),
    the free check listed globset, ignore and grep-matcher — the project's
    OWN crates — as third-party components of the customer's product.
    Only a ``path`` resolving to a Cargo.toml that declares the SAME package
    name counts; anything unresolvable is left alone rather than guessed.
    """
    raw = spec.get("path")
    if not isinstance(raw, str) or not raw:
        return False
    try:
        target = (manifest.parent / raw / "Cargo.toml").resolve()
        data = tomllib.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    package = data.get("package")
    if not isinstance(package, dict):
        return False
    name = package.get("name")
    return isinstance(name, str) and name.strip().lower() == dep_name.strip().lower()


class CargoRequirement:
    """What a Cargo version requirement states."""

    @staticmethod
    def stated(requirement: str) -> str:
        """``=1.2.3`` -> ``1.2.3`` (exact); a bare ``1.2`` -> ``^1.2`` (Cargo's
        default caret); any other requirement unchanged. A range is then
        the declared range of the component, never its version."""
        req = requirement.strip()
        exact = _EXACT.fullmatch(req)
        if exact:
            return exact.group(1)
        if _BARE.fullmatch(req):
            return "^" + req
        return req


class CargoTomlParser:
    """Parse Cargo.toml using tomllib — handles inline tables, workspace, etc."""

    tier = _TIER
    name = "structured-cargo-toml"

    def can_handle(self, file_type: str, project_path: Path) -> bool:
        return file_type == "cargo"

    def scan(self, file_type: str, file_path: Path, project_path: Path) -> ScanResult:
        try:
            data = tomllib.loads(file_path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            return ScanResult(tier=self.tier, scanner_name=self.name)

        tables = [data]
        # Also check [target.'cfg(...)'.dependencies]
        target = data.get("target", {})
        if isinstance(target, dict):
            tables += [t for t in target.values() if isinstance(t, dict)]
        deps: list[BuildFileDependency] = []
        for table in tables:
            deps.extend(self._section_deps(table, file_path))
        return ScanResult(tier=self.tier, scanner_name=self.name, dependencies=deps)

    def _section_deps(self, table: dict[str, object], file_path: Path) -> list[BuildFileDependency]:
        deps: list[BuildFileDependency] = []
        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            dep_table = table.get(section, {})
            if not isinstance(dep_table, dict):
                continue
            for name, spec in dep_table.items():
                version = ""
                if isinstance(spec, str):
                    version = spec
                elif isinstance(spec, dict):
                    # Skip workspace-inherited deps: { workspace = true }
                    if spec.get("workspace"):
                        continue
                    # Skip path-only deps (no version, no git) — workspace-internal crates
                    has_path = "path" in spec
                    has_version = "version" in spec
                    has_git = "git" in spec
                    if has_path and not has_version and not has_git:
                        continue
                    # …and a `version` + `path` pair naming a crate of the same
                    # name in this tree is a workspace member too: the version
                    # is for publishing, the path is what actually builds.
                    if has_path and _is_local_crate(spec, file_path, str(name)):
                        continue
                    version = spec.get("version", "")
                # Use the canonical crate name if renamed via `package = "real-name"`
                canonical_name = str(spec.get("package", name)) if isinstance(spec, dict) else name
                deps.append(BuildFileDependency(
                    name=canonical_name,
                    version=CargoRequirement.stated(str(version)),
                    ecosystem="cargo",
                    source_file=str(file_path),
                    confidence=_CONFIDENCE,
                    tier=self.tier,
                    detection_method="tomllib-cargo",
                ))
        return deps
