"""#490: pnpm packages keys of lockfile 5, 6 and 9, and the dev marks."""

from __future__ import annotations

from pathlib import Path

import pytest

from jochwacht_sbom.sbom.scanner import _pnpm_name_version, scan_pnpm_lock_yaml


@pytest.mark.parametrize(("key", "expected"), [
    ("/lodash/4.17.21", ("lodash", "4.17.21")),                              # 5
    ("/@babel/core/7.22.0_supports-color@9.0.0", ("@babel/core", "7.22.0")),  # 5, peer
    ("/lodash@4.17.21", ("lodash", "4.17.21")),                              # 6
    ("/@algolia/autocomplete-core@1.9.3(algoliasearch@4.13.1)",
     ("@algolia/autocomplete-core", "1.9.3")),                               # 6, peer
    ("/foo@1.0.0(@types/react@18.0.0)", ("foo", "1.0.0")),
    ("lodash@4.17.21", ("lodash", "4.17.21")),                               # 9
    ("@babel/core@7.26.9", ("@babel/core", "7.26.9")),
])
def test_every_key_format(key: str, expected: tuple[str, str]) -> None:
    assert _pnpm_name_version(key) == expected


def test_lockfile_5_dev_and_optional_marks(tmp_path: Path) -> None:
    lock = tmp_path / "pnpm-lock.yaml"
    lock.write_text(
        "lockfileVersion: 5.4\n"
        "packages:\n"
        "  /a/1.0.0:\n    resolution: {integrity: sha512-AAAA}\n    dev: false\n"
        "  /b/2.0.0:\n    resolution: {integrity: sha512-AAAA}\n    dev: true\n"
        "  /c/3.0.0:\n    resolution: {integrity: sha512-AAAA}\n    dev: false\n"
        "    optional: true\n",
        encoding="utf-8")
    got = {(d.name, d.version): d.scope for d in scan_pnpm_lock_yaml(lock)}
    assert got == {("a", "1.0.0"): "", ("b", "2.0.0"): "excluded", ("c", "3.0.0"): "optional"}
