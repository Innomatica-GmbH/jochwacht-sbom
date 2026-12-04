"""#417: the checksums Cargo.lock, yarn.lock (v1) and pnpm-lock.yaml state
for a package are in the bill; go.sum's h1: and Yarn Berry's checksum are not
checksums of the package and say so.

Measured 04.12.2026 against a963800: routinator 457 of 457 crates, querybook
3502 npm packages, coredns 131 modules with jochwacht:go-h1 (the standard
library has none), jest (Berry) none. The fixtures are excerpts of these
real files (fixtures/checksums_417/SOURCE.md).
"""

from __future__ import annotations

import base64
import json
import shutil
from pathlib import Path
from typing import Any

from click.testing import CliRunner

from jochwacht_sbom.cli import main

FIX = Path(__file__).resolve().parent / "fixtures" / "checksums_417"


def _bill(tmp_path: Path, kind: str) -> tuple[dict[str, dict[str, Any]], str]:
    root = tmp_path / kind
    shutil.copytree(FIX / kind, root)
    out = tmp_path / "bill.json"
    res = CliRunner().invoke(main, [str(root), "--sbom", str(out)])
    assert res.exit_code == 0, res.output
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["specVersion"] in ("1.6", "1.7")
    return ({f"{c['name']}@{c.get('version', '')}": c for c in doc["components"]},
            " ".join(res.output.split()))


def _sri_hex(integrity: str) -> str:
    return base64.b64decode(integrity.split("-", 1)[1]).hex()


def test_cargo_lock_checksum_is_sha256(tmp_path: Path) -> None:
    comps, out = _bill(tmp_path, "cargo")
    assert comps["adler2@2.0.1"]["hashes"] == [{
        "alg": "SHA-256",
        "content": "320119579fcad9c21884f5c4861d16174d0e06250625266f50fe6898340abefa"}]
    assert all(c.get("hashes") for c in comps.values())
    assert not any(name.startswith("routinator@") for name in comps)   # the crate itself
    assert "Not in the bill: 2 of 2 component(s) without a licence, 0 without a checksum." \
        in out
    assert "taken over" not in out


def test_yarn_v1_integrity_as_npm(tmp_path: Path) -> None:
    comps, out = _bill(tmp_path, "yarn1")
    assert comps["@babel/code-frame@7.0.0"]["hashes"] == [{
        "alg": "SHA-512", "content": _sri_hex(
            "sha512-OfC2uemaknXr87bdLUkWog7nYuliM9Ij5HUcajsVcMCpQrcLmtxRbVFTIqmcSkSeYRBFBRxs2"
            "FiUqFJDLdiebA==")}]
    assert comps["@babel/code-frame@7.10.3"]["hashes"][0]["content"] == _sri_hex(
        "sha512-fDx9eNW0qz0WkUeqL6tXEXzVlPh6Y5aCDEZesl0xBGA8ndRukX91Uk44ZqnkECp01NAZUdCAl+"
        "aiQNGi0k88Eg==")
    assert "Yarn Berry" not in out


def test_yarn_berry_checksum_is_not_the_package_s(tmp_path: Path) -> None:
    comps, out = _bill(tmp_path, "berry")
    assert comps["@11ty/gray-matter@1.0.0"] and not any(c.get("hashes")
                                                       for c in comps.values())
    assert ("yarn.lock (Yarn Berry) states checksums of yarn's own cache archive, not of "
            "the published package: not taken over.") in out


def test_pnpm_resolution_integrity(tmp_path: Path) -> None:
    comps, _ = _bill(tmp_path, "pnpm")
    lock = (FIX / "pnpm" / "pnpm-lock.yaml").read_text(encoding="utf-8")
    assert comps and all(c.get("hashes") for c in comps.values())
    for comp in comps.values():
        assert comp["hashes"][0]["alg"] == "SHA-512"
        sri = "sha512-" + base64.b64encode(bytes.fromhex(comp["hashes"][0]["content"])).decode()
        assert sri in lock


def test_go_sum_h1_is_a_property_and_no_checksum(tmp_path: Path) -> None:
    comps, out = _bill(tmp_path, "go")
    expr = comps["github.com/antonmedv/expr@1.15.5"]
    assert "hashes" not in expr
    props = {p["name"]: p["value"] for p in expr.get("properties", [])}
    assert props["jochwacht:go-h1"] == "h1:y0Iz3cEwmpRz5/r3w4qQR0MfIqJGdGM1zbhD/v0G5Vg="
    assert "h1:0E/6TxnOlRNp81GMzX9QfDPAmHo2Phg00y4JUv1ihsE=" not in json.dumps(comps)
    assert ("go.sum states the Go directory hash (h1:), no checksum of a file: it stands as "
            "the property jochwacht:go-h1, the Go components count as without a checksum."
            ) in out
