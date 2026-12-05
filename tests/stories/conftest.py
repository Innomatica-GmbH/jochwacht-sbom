"""The bill fixture of the story tests (helpers: storykit.py)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner
from storykit import Bill

from jochwacht_sbom.cli import main


@pytest.fixture
def bill(tmp_path: Path) -> Any:
    """Run the collector on *project* as a customer does; the bill and the
    output come back."""
    def run(project: Path, *args: str, env: dict[str, str] | None = None) -> Bill:
        out = tmp_path / "bill.cdx.json"
        res = CliRunner().invoke(main, [str(project), "--sbom", str(out), *args], env=env)
        doc = json.loads(out.read_text(encoding="utf-8")) if out.exists() else {}
        lines = res.output.strip().splitlines()
        return Bill(doc, " ".join(res.output.split()),
                    " ".join(lines[-1].split()) if lines else "", res.exit_code)
    return run
