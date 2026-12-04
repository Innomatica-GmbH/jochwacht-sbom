"""0.18.1 — the free CRA readiness report is no longer offered.

Red before: the default run ended with "Free CRA readiness report: …",
--help offered it, a send promised the report "within 24 hours" and the
--output path pointed to check@innomatica.de. --send itself stays until
0.19 so that no script breaks; only the texts change.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from click.testing import CliRunner

from jochwacht_sbom.cli import main

_GONE = ("free cra readiness report", "free report:", "24 hours", "check@innomatica.de")


def _project(tmp_path: Path) -> Path:
    p = tmp_path / "proj"
    p.mkdir()
    (p / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.10)\nproject(proj)\n"
        "find_package(OpenSSL REQUIRED)\n", encoding="utf-8",
    )
    return p


def _assert_gone(text: str) -> None:
    low = text.lower()
    for phrase in _GONE:
        assert phrase not in low, (phrase, text)


def test_help_names_the_subscription_send() -> None:
    """12.11.2026: --send sends to the subscription; the free report stays gone."""
    res = CliRunner().invoke(main, ["--help"])
    assert res.exit_code == 0
    text = " ".join(res.output.split())
    assert "JOCHWACHT_API_KEY" in text and "subscription" in text
    _assert_gone(res.output)


def test_send_success_promises_nothing(tmp_path: Path) -> None:
    proj = _project(tmp_path)
    from test_send_status import result

    answer = result(label="5")
    with patch("jochwacht_sbom.api.Client.upload", return_value=answer) as up:
        res = CliRunner().invoke(main, [str(proj), "--send", "--yes"],
                                 env={"JOCHWACHT_API_KEY": "jw_test_" + "k" * 24})
    assert res.exit_code == 0, res.output
    up.assert_called_once()
    assert "version 5" in res.output
    _assert_gone(res.output)


def test_output_path_names_no_mail_address(tmp_path: Path) -> None:
    proj = _project(tmp_path)
    out = tmp_path / "payload.json"
    res = CliRunner().invoke(main, [str(proj), "--output", str(out)])
    assert res.exit_code == 0, res.output
    assert out.is_file()
    _assert_gone(res.output)


def test_the_hidden_url_of_the_free_report_is_refused_on_send(tmp_path: Path) -> None:
    """--url pointed at the former check/submit endpoint; since 05.12.2026 it
    has no default, and a value given with --send is refused before a scan."""
    res = CliRunner().invoke(main, [str(_project(tmp_path)), "--send", "--yes",
                                    "--url", "https://example.invalid/x"],
                             env={"JOCHWACHT_API_KEY": "jw_test_" + "k" * 24})
    assert res.exit_code == 1, res.output
    assert "--url belonged to the free report" in " ".join(res.output.split())
