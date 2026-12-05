"""0.22.0 findings of the new-customer trial, fixed before the tag.

a (Flask 49943b5a): the output said "98 of 98 … without a checksum" under
"Fields the project does not state", while uv.lock states checksums for 78
of 79 packages. Decision of the coordination (04.12.2026): read the
checksums of uv.lock, poetry.lock and Pipfile.lock as in #319 (b); a public
tool must not say the project states nothing where it does. The sentence
now speaks of the bill and names lockfiles whose checksums no reader takes
over yet.

b (uptime-kuma): ts-node stood with version "^10.9.1" from a package.json
without lockfile. A range is no version.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import tomllib
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from jochwacht_sbom.cli import main

FLASK = Path(__file__).resolve().parent / "fixtures" / "flask_49943b5a"


def _bill(proj: Path) -> tuple[list[dict[str, Any]], str]:
    res = CliRunner().invoke(main, [str(proj), "--sbom", str(proj.parent / "bill.json")])
    assert res.exit_code == 0, res.output
    doc = json.loads((proj.parent / "bill.json").read_text(encoding="utf-8"))
    return doc["components"], " ".join(res.output.split())


def _props(comp: dict[str, Any]) -> dict[str, str]:
    return {p["name"]: p["value"] for p in comp.get("properties", [])}


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def test_the_real_flask_lock(tmp_path: Path) -> None:
    proj = tmp_path / "flask"
    proj.mkdir()
    for name in ("uv.lock", "pyproject.toml"):
        shutil.copy(FLASK / name, proj / name)
    comps, out = _bill(proj)
    lock = {(p["name"], p["version"]): p
            for p in tomllib.loads((FLASK / "uv.lock").read_text(encoding="utf-8"))["package"]}
    with_hash = [c for c in comps if c.get("hashes")]
    assert len(lock) == 79 and len(with_hash) == 78        # flask itself is the project
    for comp in with_hash:
        pkg = lock[(comp["name"], comp["version"])]
        sdist = (pkg.get("sdist") or {}).get("hash")
        stated = sdist or pkg["wheels"][0]["hash"]
        assert comp["hashes"] == [{"alg": "SHA-256", "content": stated.split(":", 1)[1]}]
        assert _props(comp)["jochwacht:hash-file"] == (
            (pkg["sdist"] if sdist else pkg["wheels"][0])["url"].rsplit("/", 1)[-1])
    anyio = next(c for c in comps if c["name"] == "anyio")
    assert _props(anyio)["jochwacht:hash-file"] == "anyio-4.14.2.tar.gz"
    assert "Fields the project does not state" not in out
    assert "0 without a checksum" in out                    # 78 of 78 carry one


def test_several_wheels_and_no_sdist_is_said_not_denied(tmp_path: Path) -> None:
    proj = tmp_path / "p"
    proj.mkdir()
    (proj / "uv.lock").write_text(f"""version = 1
[[package]]
name = "app"
version = "0.1.0"
source = {{ virtual = "." }}
dependencies = [{{ name = "greenlet" }}]

[[package]]
name = "greenlet"
version = "3.0.0"
source = {{ registry = "https://pypi.org/simple" }}
wheels = [
    {{ url = "https://x.test/g-cp312-linux.whl", hash = "sha256:{_sha('a')}" }},
    {{ url = "https://x.test/g-cp312-win.whl", hash = "sha256:{_sha('b')}" }},
]
""", encoding="utf-8")
    comps, out = _bill(proj)
    assert "hashes" not in comps[0]
    assert ("1 component(s) with a checksum per file (wheels for several platforms, no "
            "sdist), none for the package as a whole: not in the bill.") in out
    assert "0 without a checksum" in out


@pytest.mark.parametrize("layout", ["files", "metadata"])
def test_poetry_lock(tmp_path: Path, layout: str) -> None:
    files = (f'{{file = "requests-2.31.0-py3-none-any.whl", hash = "sha256:{_sha("w")}"}},'
             f' {{file = "requests-2.31.0.tar.gz", hash = "sha256:{_sha("s")}"}}')
    pkg = '[[package]]\nname = "requests"\nversion = "2.31.0"\n'
    text = (pkg + f"files = [{files}]\n" if layout == "files"
            else pkg + f'\n[metadata.files]\nrequests = [{files}]\n')
    proj = tmp_path / "p"
    proj.mkdir()
    (proj / "poetry.lock").write_text(text, encoding="utf-8")
    comps, _ = _bill(proj)
    assert comps[0]["hashes"] == [{"alg": "SHA-256", "content": _sha("s")}]
    assert _props(comps[0])["jochwacht:hash-file"] == "requests-2.31.0.tar.gz"


def test_pipfile_lock_and_requirements_with_hashes(tmp_path: Path) -> None:
    proj = tmp_path / "p"
    (proj / "svc").mkdir(parents=True)
    (proj / "Pipfile.lock").write_text(json.dumps({"default": {
        "six": {"version": "==1.16.0", "hashes": [f"sha256:{_sha('six')}"]},
        "idna": {"version": "==3.7", "hashes": [f"sha256:{_sha('i1')}",
                                                 f"sha256:{_sha('i2')}"]}}}),
        encoding="utf-8")
    (proj / "svc" / "requirements.txt").write_text(
        f"attrs==23.2.0 \\\n    --hash=sha256:{_sha('attrs')}\n"
        f"certifi==2024.2.2 \\\n    --hash=sha256:{_sha('c1')} \\\n"
        f"    --hash=sha256:{_sha('c2')}\n", encoding="utf-8")
    comps, out = _bill(proj)
    by = {c["name"]: c for c in comps}
    assert by["six"]["hashes"] == [{"alg": "SHA-256", "content": _sha("six")}]
    assert by["attrs"]["hashes"] == [{"alg": "SHA-256", "content": _sha("attrs")}]
    assert by["attrs"]["version"] == "23.2.0"
    assert "hashes" not in by["idna"] and "hashes" not in by["certifi"]
    assert "jochwacht:hash-file" not in _props(by["six"])    # pip names no file
    # #510: pip and Pipfile.lock name no file, so no "wheels, no sdist"
    assert "2 component(s) with several checksums without file names" in out
    assert "checksum per file" not in out


def test_a_cargo_lock_checksum_is_taken_over(tmp_path: Path) -> None:
    """Up to #417 the run said "Checksums that Cargo.lock state(s) are not taken
    over"; now the checksum is in the bill."""
    proj = tmp_path / "p"
    proj.mkdir()
    (proj / "Cargo.lock").write_text(
        'version = 3\n\n[[package]]\nname = "serde"\nversion = "1.0.200"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        f'checksum = "{_sha("serde")}"\n', encoding="utf-8")
    _, out = _bill(proj)
    assert "Not in the bill: 1 of 1 component(s) without a licence, 0 without a checksum." \
        in out
    assert "taken over" not in out


def test_a_range_is_no_version(tmp_path: Path) -> None:
    """uptime-kuma extra/push-examples/typescript-fetch/package.json."""
    proj = tmp_path / "kuma"
    ex = proj / "extra" / "push-examples" / "typescript-fetch"
    ex.mkdir(parents=True)
    (ex / "package.json").write_text(json.dumps({"devDependencies": {
        "@types/node": "^20.6.0", "ts-node": "^10.9.1", "tslib": "2.6.2"}}),
        encoding="utf-8")
    comps, _ = _bill(proj)
    by = {c["name"]: c for c in comps}
    ts_node = by["ts-node"]
    assert "version" not in ts_node and ts_node["purl"] == "pkg:npm/ts-node"
    assert _props(ts_node)["jochwacht:declared-range"] == "^10.9.1"
    assert by["tslib"]["version"] == "2.6.2"                 # an exact version stays
    assert not any(ch in c.get("version", "") for c in comps for ch in "^~<>* ")
