"""Helpers of the story tests of the coordination's tickets: each walks its ticket's
acceptance criteria on the real case the ticket names, through the command
line as a customer runs it. Run one with ``pytest --story <nr>``; the story
workflow (.github/workflows/story.yml) is the small run with STORY=<nr>."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

FIX = Path(__file__).resolve().parents[1] / "fixtures"


@dataclass
class Bill:
    doc: dict[str, Any]
    output: str          # whitespace folded: rich wraps at the terminal width
    last_line: str
    exit_code: int

    @property
    def components(self) -> list[dict[str, Any]]:
        return list(self.doc.get("components", []))

    def of(self, prefix: str) -> list[dict[str, Any]]:
        return [c for c in self.components if c.get("purl", "").startswith(prefix)]


def props(comp: dict[str, Any]) -> dict[str, str]:
    return {p["name"]: p["value"] for p in comp.get("properties", [])}


def scope(comp: dict[str, Any]) -> str:
    return str(comp.get("scope", "required"))


def valid_cyclonedx(doc: dict[str, Any]) -> None:
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator

    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(doc)) is None
