"""Tests for the jochwacht-sbom CLI (no network access).

Status messages go to stderr (rich Console), the dry-run payload JSON goes to
stdout — so ``result.output`` of a dry run is directly ``json.loads``-able.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest
from click.testing import CliRunner

from jochwacht_sbom import cli as check_cli

if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture
def demo_project(tmp_path: Path) -> Path:
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    return tmp_path


def test_dry_run_prints_the_upload_and_uploads_nothing(demo_project: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(check_cli.main, [str(demo_project), "--dry-run"])
    assert result.exit_code == 0, result.stderr
    doc = json.loads(result.stdout)
    assert doc["bomFormat"] == "CycloneDX"
    assert doc["components"][0]["name"] == "requests"
    assert "nothing was sent" in result.stderr


def test_output_writes_valid_payload_file(demo_project: Path, tmp_path: Path) -> None:
    out = tmp_path / "payload.json"
    runner = CliRunner()
    result = runner.invoke(check_cli.main, [str(demo_project), "--output", str(out)])
    assert result.exit_code == 0, result.stderr
    parsed = json.loads(out.read_text(encoding="utf-8"))
    assert parsed["bomFormat"] == "CycloneDX"
    assert parsed["components"][0]["name"] == "requests"


_KEY = "jw_test_" + "k" * 24  # a stand-in, never a real key


def _answer() -> dict[str, object]:
    from test_send_status import result

    return result(label="5")


def test_send_happy_path_names_the_version(
    demo_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """12.11.2026: --send sends the SBOM to the subscription (key from the
    environment); the answer names the version."""
    from jochwacht_sbom import api

    monkeypatch.setattr(api.Client, "upload", lambda self, sbom, *, product, version: _answer())
    monkeypatch.setenv("JOCHWACHT_API_KEY", _KEY)
    result = CliRunner().invoke(check_cli.main, [str(demo_project), "--send", "--yes"])
    assert result.exit_code == 0, result.stderr
    assert "version 5" in result.stderr
    assert _KEY not in result.stderr


def test_default_transmits_nothing_and_send_needs_the_key(
    demo_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The default run writes the SBOM and sends NOTHING. --send needs the
    key of the subscription in JOCHWACHT_API_KEY."""
    runner = CliRunner()
    result = runner.invoke(check_cli.main, [str(demo_project)])
    assert result.exit_code == 0
    assert "Nothing was transmitted" in result.stderr

    monkeypatch.delenv("JOCHWACHT_API_KEY", raising=False)
    result = runner.invoke(check_cli.main, [str(demo_project), "--send"])
    assert result.exit_code == 1
    assert "JOCHWACHT_API_KEY" in result.stderr


def test_code_and_voucher_end_with_a_message(
    demo_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The free report is gone: --code, --voucher and --email with --send end
    with a clear message instead of a send."""
    monkeypatch.setenv("JOCHWACHT_API_KEY", _KEY)
    result = CliRunner().invoke(
        check_cli.main,
        [str(demo_project), "--send", "--yes", "--code", "CHK-A-1111", "--voucher", "X"],
    )
    assert result.exit_code == 1
    assert "no longer offered" in " ".join(result.stderr.split())


def test_empty_project_exits_2(tmp_path: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(check_cli.main, [str(tmp_path), "--dry-run"])
    assert result.exit_code == 2
    assert "No supported build system found" in result.stderr
    assert "BUILD directory" in result.stderr


def test_upload_error_maps_to_exit_1(
    demo_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from jochwacht_sbom import api

    def _boom(self: object, sbom: bytes, *, product: str, version: object) -> dict[str, object]:
        raise api.ApiError("endpoint down")

    monkeypatch.setattr(api.Client, "upload", _boom)
    monkeypatch.setenv("JOCHWACHT_API_KEY", _KEY)
    result = CliRunner().invoke(check_cli.main, [str(demo_project), "--send", "--yes"])
    assert result.exit_code == 1
    assert "endpoint down" in result.stderr


def test_the_upload_never_names_the_folder_anonymize_is_not_needed(demo_project: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(check_cli.main, [str(demo_project), "--dry-run", "--anonymize"])
    assert result.exit_code == 0, result.stderr
    assert demo_project.name not in result.stdout
    assert "--anonymize belonged to the free report" in " ".join(result.stderr.split())
