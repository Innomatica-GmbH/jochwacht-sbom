"""#319: the bill takes licences, checksums and the project's own name from
what the project states — nothing looked up.

neukunde (uptime-kuma, 0.21.1): 0 licences of 1,187 components, no hashes,
the root named after the folder. Decision of the coordination (04.12.2026):
licence and checksum from the lockfile, the root from package.json, the
closing output names what is missing; NO dependency graph (Ivan's rule of
11.09.2026: the graph stays in the suite), and the output says so.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from jochwacht_sbom.cli import main
from jochwacht_sbom.sbom.scanner import npm_license, sri_hashes

TARBALL = b"express-4.22.3.tgz bytes"
SRI = "sha512-" + base64.b64encode(hashlib.sha512(TARBALL).digest()).decode()


def _project(tmp_path: Path) -> Path:
    proj = tmp_path / "kuma-checkout"
    proj.mkdir()
    (proj / "package.json").write_text(json.dumps(
        {"name": "uptime-kuma", "version": "3.0.0-beta.4", "license": "MIT"}),
        encoding="utf-8")
    (proj / "package-lock.json").write_text(json.dumps({
        "name": "uptime-kuma", "lockfileVersion": 3, "packages": {
            "": {"name": "uptime-kuma", "version": "3.0.0-beta.4", "license": "MIT"},
            "node_modules/express": {"version": "4.22.3", "license": "MIT",
                                     "integrity": SRI,
                                     "dependencies": {"accepts": "~1.3.8"}},
            "node_modules/accepts": {"version": "1.3.8", "license": "MIT"},
            "node_modules/nolicence": {"version": "1.0.0"},
        }}), encoding="utf-8")
    return proj


def _bill(proj: Path, *args: str) -> tuple[dict[str, Any], str]:
    res = CliRunner().invoke(main, [str(proj), *args])
    assert res.exit_code == 0, res.output
    doc: dict[str, Any] = json.loads((proj / "sbom.cdx.json").read_text(encoding="utf-8"))
    return doc, " ".join(res.output.split())


def test_licence_and_checksum_from_the_lockfile(tmp_path: Path) -> None:
    doc, _ = _bill(_project(tmp_path))
    by = {c["name"]: c for c in doc["components"]}
    express = by["express"]
    assert express["licenses"] == [{"license": {"id": "MIT"}}]
    assert express["hashes"] == [{"alg": "SHA-512",
                                  "content": hashlib.sha512(TARBALL).hexdigest()}]
    props = {p["name"]: p["value"] for p in express["properties"]}
    assert props["jochwacht:evidence:license"] == "package-lock.json"
    assert "licenses" not in by["nolicence"] and "hashes" not in by["accepts"]


def test_the_root_is_the_project_of_package_json(tmp_path: Path) -> None:
    doc, _ = _bill(_project(tmp_path))
    root = doc["metadata"]["component"]
    assert (root["name"], root["version"]) == ("uptime-kuma", "3.0.0-beta.4")
    assert root["licenses"] == [{"license": {"id": "MIT"}}]
    assert "kuma-checkout" not in json.dumps(doc)


def test_a_release_label_stands_beside_the_version_of_package_json(tmp_path: Path) -> None:
    doc, _ = _bill(_project(tmp_path), "--release", "v3-rc")
    root = doc["metadata"]["component"]
    assert root["version"] == "3.0.0-beta.4"
    assert {"name": "jochwacht:release-label", "value": "v3-rc"} in root["properties"]


def test_no_dependency_graph_and_the_output_says_what_is_missing(tmp_path: Path) -> None:
    doc, out = _bill(_project(tmp_path))
    assert "dependencies" not in doc
    assert ("Not in the bill: 1 of 3 component(s) without a licence, "
            "2 without a checksum.") in out
    assert ("The bill holds no dependency graph (CycloneDX dependencies): this collector "
            "does not read one.") in out


def test_the_upload_carries_licence_and_checksum(tmp_path: Path) -> None:
    proj = _project(tmp_path)
    res = CliRunner().invoke(main, [str(proj), "--dry-run"])
    assert res.exit_code == 0, res.output
    express = next(c for c in json.loads(res.stdout_bytes)["components"]
                   if c["name"] == "express")
    assert express["licenses"] and express["hashes"]


def test_the_upload_carries_every_field_of_the_root(tmp_path: Path) -> None:
    """neukunde (uptime-kuma, c182f3b): sent.cdx.json lost the root's MIT,
    the local bill had it. docs/sending.md: --send uploads "the full bill, with every
    field it holds"; only name and version are the upload's own."""
    proj = _project(tmp_path)
    local, _ = _bill(proj, "--release", "v3-rc")
    res = CliRunner().invoke(main, [str(proj), "--dry-run", "--release", "v3-rc",
                                    "--product", "kuma"])
    assert res.exit_code == 0, res.output
    sent = json.loads(res.stdout_bytes)["metadata"]["component"]
    root = local["metadata"]["component"]
    assert (sent["name"], sent["version"]) == ("kuma", "v3-rc")
    assert sent["licenses"] == root["licenses"] == [{"license": {"id": "MIT"}}]
    own = {"name", "version", "properties"}                  # the label is the version
    assert {k: v for k, v in sent.items() if k not in own} == {
        k: v for k, v in root.items() if k not in own}
    assert "properties" not in sent
    readme = " ".join((Path(__file__).resolve().parents[1] / "docs" / "sending.md")
                      .read_text(encoding="utf-8").split())
    assert "`--send` uploads the full bill, with every field it holds" in readme


def test_the_bill_is_valid_cyclonedx(tmp_path: Path) -> None:
    pytest.importorskip("cyclonedx.validation.json")
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator

    proj = _project(tmp_path)
    _bill(proj)
    raw = (proj / "sbom.cdx.json").read_text(encoding="utf-8")
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(raw) is None


@pytest.mark.parametrize(("value", "expected"), [
    ("MIT", "MIT"), ("(MIT OR Apache-2.0)", "(MIT OR Apache-2.0)"),
    ({"type": "BSD-3-Clause"}, "BSD-3-Clause"),
    ([{"type": "MIT"}, {"type": "GPL-2.0"}], "MIT OR GPL-2.0"), (None, ""), (3, ""),
])
def test_npm_licence_forms(value: object, expected: str) -> None:
    assert npm_license(value) == expected


def test_sri_forms() -> None:
    sha1 = hashlib.sha1(b"x").digest()                       # noqa: S324 - npm's own field
    assert sri_hashes("sha1-" + base64.b64encode(sha1).decode()) == {"SHA-1": sha1.hex()}
    assert sri_hashes("md5-abc sha512-!!") == {}
    assert sri_hashes(None) == {}


def test_the_readme_says_it() -> None:
    readme = " ".join((Path(__file__).resolve().parents[1] / "docs" / "bill.md")
                      .read_text(encoding="utf-8").split())
    assert ("Licence and checksum come from the lockfile where it states them (npm: "
            "`license`, `integrity` as SHA-512), never looked up.") in readme
    assert "The bill holds no dependency graph; the run says so" in readme
