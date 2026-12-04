"""#317: before sending I see exactly what goes up.

``--dry-run`` printed the free report's old payload (``voucher``,
``contact_email: dry-run@localhost``) while ``--send`` uploads the full bill
written to ``.jochwacht/sent.cdx.json``. Now both come from the same function
with the same input: the bytes shown are the bytes sent, apart from
``serialNumber`` and ``metadata.timestamp``, which are new on every run (and
the output says so).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner
from test_send_status import KEY, result

from jochwacht_sbom import api
from jochwacht_sbom.cli import main


def _project(tmp_path: Path) -> Path:
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "requirements.txt").write_text("requests==2.31.0\nurllib3==2.2.1\n",
                                          encoding="utf-8")
    (proj / "package-lock.json").write_text(json.dumps({
        "name": "app", "lockfileVersion": 3, "packages": {
            "": {"name": "app", "version": "1.0.0"},
            "node_modules/left-pad": {"version": "1.3.0", "license": "WTFPL"}}}),
        encoding="utf-8")
    return proj


def _without_run_fields(raw: bytes) -> dict[str, Any]:
    doc: dict[str, Any] = json.loads(raw)
    doc.pop("serialNumber")
    doc["metadata"].pop("timestamp")
    return doc


@pytest.mark.parametrize("args", [[], ["--release", "2.0.0", "--product", "Gateway X"]])
def test_the_dry_run_shows_what_send_uploads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                             args: list[str]) -> None:
    proj = _project(tmp_path)
    shown = CliRunner().invoke(main, [str(proj), "--send", "--dry-run", *args])
    assert shown.exit_code == 0, shown.output
    assert "nothing was sent" in shown.stderr
    assert "serialNumber and timestamp are new on every run" in " ".join(shown.stderr.split())
    assert not (proj / ".jochwacht").exists()      # a dry run writes no upload copy

    sent: list[bytes] = []
    monkeypatch.setattr(api.Client, "upload",
                        lambda self, sbom, **_: sent.append(sbom) or result())
    monkeypatch.setenv("JOCHWACHT_API_KEY", KEY)
    done = CliRunner().invoke(main, [str(proj), "--send", "--yes", *args])
    assert done.exit_code == 0, done.output
    assert sent == [(proj / ".jochwacht" / "sent.cdx.json").read_bytes()]

    assert _without_run_fields(shown.stdout_bytes) == _without_run_fields(sent[0])
    # byte for byte once the two run fields carry the same value
    doc = json.loads(shown.stdout_bytes)
    same = shown.stdout_bytes.replace(doc["serialNumber"].encode(),
                                      json.loads(sent[0])["serialNumber"].encode())
    same = same.replace(doc["metadata"]["timestamp"].encode(),
                        json.loads(sent[0])["metadata"]["timestamp"].encode())
    assert same == sent[0]


def test_the_dry_run_carries_nothing_of_the_old_payload(tmp_path: Path) -> None:
    res = CliRunner().invoke(main, [str(_project(tmp_path)), "--dry-run"])
    assert res.exit_code == 0, res.output
    doc = json.loads(res.stdout_bytes)
    assert doc["bomFormat"] == "CycloneDX"
    for old in ("voucher", "contact_email", "dry-run@localhost", "schema_version",
                "project_label"):
        assert old not in res.stdout, old


def test_output_writes_the_same_file(tmp_path: Path) -> None:
    proj = _project(tmp_path)
    out = tmp_path / "upload.cdx.json"
    written = CliRunner().invoke(main, [str(proj), "--output", str(out)])
    shown = CliRunner().invoke(main, [str(proj), "--dry-run"])
    assert written.exit_code == 0 and shown.exit_code == 0
    assert _without_run_fields(out.read_bytes()) == _without_run_fields(shown.stdout_bytes)
