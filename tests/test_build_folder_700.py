"""#700: reading the build folder; without one the bill stays byte-identical.

The bills in tests/fixtures/bills_before_700 were written by main 1bf0efc,
before this change, for three real projects without a build folder.
"""

from __future__ import annotations

import re
import shutil
from pathlib import Path

import pytest
from click.testing import CliRunner

from jochwacht_sbom.cli import main
from jochwacht_sbom.payload import CheckComponent
from jochwacht_sbom.sbom.build_folder import BUILD_FILES, cmake_cache
from jochwacht_sbom.sbom_out import upload_doc

FIX = Path(__file__).resolve().parent / "fixtures"
BEFORE = FIX / "bills_before_700"


def _bill(project: Path, tmp_path: Path, *args: str) -> tuple[bytes, str, int]:
    out = tmp_path / "out.json"
    res = CliRunner().invoke(main, [str(project), "--sbom", str(out), "--no-send", *args])
    raw = out.read_bytes() if out.exists() else b""
    raw = re.sub(rb'"serialNumber": "urn:uuid:[0-9a-f-]+"',
                 b'"serialNumber": "urn:uuid:00000000-0000-0000-0000-000000000000"', raw)
    raw = re.sub(rb'"timestamp": "[^"]+"', b'"timestamp": "1970-01-01T00:00:00+00:00"', raw)
    return _tool_version(raw), res.output, res.exit_code


def _tool_version(raw: bytes) -> bytes:
    """The version of this tool in metadata.tools: what the bill says of the
    project does not change with a release (0.23.0 wrote the saved bills)."""
    return re.sub(rb'("name": "jochwacht-sbom",\s*"version": ")[^"]+"', rb'\g<1>0.0.0"', raw)


@pytest.mark.parametrize("name", ["curaengine_2dcc3ec", "polly_4384160", "assimp_013cf2c"])
def test_without_a_build_folder_the_bill_is_byte_identical(
        tmp_path: Path, name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    # the run the saved bills come from: no release named (conftest sets one)
    for var in ("JOCHWACHT_RELEASE", "JOCHWACHT_PRODUCT"):
        monkeypatch.delenv(var, raising=False)
    project = tmp_path / "p"
    shutil.copytree(FIX / name, project)
    raw, output, code = _bill(project, tmp_path)
    assert code == 0, output
    assert raw == _tool_version((BEFORE / f"{name}.cdx.json").read_bytes())


def test_a_folder_without_a_build_file_is_refused(tmp_path: Path) -> None:
    project = tmp_path / "p"
    shutil.copytree(FIX / "paho_e9bc8c2", project, ignore=shutil.ignore_patterns("build"))
    empty = tmp_path / "empty"
    empty.mkdir()
    _, output, code = _bill(project, tmp_path, "--build-dir", str(empty))
    assert code == 2
    assert "--build-dir holds no build file this tool reads" in " ".join(output.split())
    assert cmake_cache(empty) == (None, "--build-dir holds no build file this tool reads ("
                                  + ", ".join(BUILD_FILES) + ")")


def test_the_evidence_travels_in_the_upload_without_a_path_outside() -> None:
    comp = CheckComponent(name="OpenSSL", version="3.0.13", ecosystem="cmake",
                          properties={"evidence:version": "<--build-dir>/CMakeCache.txt: "
                                                          "_OPENSSL_VERSION"})
    from jochwacht_sbom.payload import CheckStats

    doc = upload_doc([comp], CheckStats())
    props = {p["name"]: p["value"] for p in doc["components"][0]["properties"]}
    assert props["jochwacht:evidence:version"] == "<--build-dir>/CMakeCache.txt: _OPENSSL_VERSION"


def test_what_the_build_did_not_take_gets_no_version_from_this_machine(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Parity 08.12.2026: the switched-off OpenSSL of the cmake-configured
    corpus took the host's 3.0.13 from pkg-config. Here every library is
    "installed" in a version; LibreSSL, not in the build, takes none."""
    from jochwacht_sbom.sbom import sysresolve

    monkeypatch.setattr(sysresolve, "pkg_config_lookup",
                        lambda name: (name.lower(), "9.9.9", ""))
    project = tmp_path / "paho"
    shutil.copytree(FIX / "paho_e9bc8c2", project)
    out = tmp_path / "out.json"
    res = CliRunner().invoke(main, [str(project), "--sbom", str(out), "--no-send"])
    assert res.exit_code == 0, res.output
    import json

    comps = {c["name"]: c for c in json.loads(out.read_text())["components"]}
    assert "version" not in comps["LibreSSL"]
    assert comps["OpenSSL"]["version"] == "3.0.13"   # the build's, not the machine's
