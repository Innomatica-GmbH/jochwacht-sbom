"""#494: the folder that makes material excluded is relative to the scanned
folder however the scan was named (measured 05.12.2026 on coz: a scan of
"coz" gave "coz/benchmarks" for its crates and "benchmarks" for its copy)."""

from __future__ import annotations

from pathlib import Path

import pytest

from jochwacht_sbom.sbom.scanner import material_folder


@pytest.mark.parametrize("relative", [True, False])
def test_the_same_folder_for_a_relative_and_an_absolute_scan(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, relative: bool) -> None:
    (tmp_path / "coz" / "benchmarks" / "toy").mkdir(parents=True)
    monkeypatch.chdir(tmp_path)
    path = Path("coz") if relative else tmp_path / "coz"
    where = path / "benchmarks" / "toy"
    assert material_folder(where, path, (path,)) == "benchmarks"
    assert material_folder(path / "src", path, (path,)) == ""
