"""story(317): before sending I see exactly what goes up.

Real path, no fake: ``--dry-run`` and a real ``--send`` to an address that
does not resolve (``.invalid``, RFC 2606). neukunde (03.12.2026): the dry run
showed the old payload (voucher, ``dry-run@localhost``), --send uploaded the
bill; api.jochwacht.dev did not resolve and the error was raw.

Not part of this story: criterion 4 (the default address answers before a
release) — api.jochwacht.dev has no DNS record on 05.12.2026.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from jochwacht_sbom.cli import main

pytestmark = pytest.mark.story(317)

KEY = "jw_test_" + "k" * 24


def _json_of(output: str) -> dict[str, object]:
    lines = output.splitlines()
    start = next(i for i, ln in enumerate(lines) if ln.startswith("{"))
    end = max(i for i, ln in enumerate(lines) if ln.startswith("}"))
    doc: dict[str, object] = json.loads("\n".join(lines[start:end + 1]))
    return doc


def _fresh(doc: dict[str, object]) -> dict[str, object]:
    """serialNumber and timestamp are new on every run (the help says so)."""
    doc = dict(doc)
    doc.pop("serialNumber", None)
    meta = dict(doc["metadata"])  # type: ignore[arg-type]
    meta.pop("timestamp", None)
    doc["metadata"] = meta
    return doc


def test_the_dry_run_is_what_send_uploads_and_an_unknown_name_is_said(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    proj = tmp_path / "app"
    proj.mkdir()
    (proj / "requirements.txt").write_text("flask==3.0.0\nrequests==2.31.0\n",
                                           encoding="utf-8")
    monkeypatch.chdir(proj)
    dry = CliRunner().invoke(main, [".", "--dry-run"])
    assert dry.exit_code == 0, dry.output
    shown = _json_of(dry.output)
    assert "voucher" not in dry.output and "dry-run@localhost" not in dry.output

    env = {"JOCHWACHT_API_KEY": KEY, "JOCHWACHT_API_URL": "https://jochwacht-story.invalid"}
    sent = CliRunner().invoke(main, [".", "--send", "--yes"], env=env)
    assert sent.exit_code == 1, sent.output
    flat = " ".join(sent.output.split())
    assert ("Error: jochwacht-story.invalid is not reachable (the name does not resolve). "
            "Set the address of your Jochwacht service in JOCHWACHT_API_URL. Nothing was "
            "sent.") in flat
    uploaded = json.loads((proj / ".jochwacht" / "sent.cdx.json").read_text(encoding="utf-8"))
    assert _fresh(shown) == _fresh(uploaded)
