"""#498: the reason for the Go fallback comes from the go line.

Measured 05.12.2026 (ecosystem series): syncthing 76540b6 asks for go
1.26.2 and has a tool block (Go 1.24). With Go 1.22.2 installed the run said
"go list failed (go: errors parsing go.mod: … unknown block type: tool)":
Go 1.22 failed on the block before it compared versions, so the plain
sentence caddy got in the same situation did not come. The closing note
said "Go toolchain missing" with Go installed. Real case: syncthing's go.mod
and go.sum as a fixture, with a real Go 1.22.2 (JW_STORY_GO_OLD, the folder
of its go binary, downloaded by the story workflow with a fixed checksum);
the counter-check coz 63f83f4 go/go.mod asks for go 1.21 (JW_STORY_COZ).
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX


@pytest.fixture
def go_1222(monkeypatch: pytest.MonkeyPatch) -> None:
    where = os.environ.get("JW_STORY_GO_OLD", "")
    if not where or not (Path(where) / "go").is_file():
        pytest.fail("JW_STORY_GO_OLD must name the bin folder of Go 1.22.2")
    out = subprocess.run([str(Path(where) / "go"), "env", "GOVERSION"],  # noqa: S603
                         capture_output=True, text=True, check=True).stdout.strip()
    assert out == "go1.22.2"
    monkeypatch.setenv("PATH", f"{where}{os.pathsep}{os.environ['PATH']}")


@pytest.mark.story(498)
def test_syncthing_names_the_versions_not_the_parse_error(bill: Any, go_1222: None) -> None:
    out = " ".join(bill(FIX / "syncthing_76540b6").output.split())
    assert ("Go: go.mod asks for Go 1.26.2, the installed toolchain is 1.22.2, and the "
            "collector never lets go download one") in out
    assert "unknown block type" not in out
    assert ("Go: Go toolchain too old: the Go part of the bill is imprecise (go.mod "
            "requirements, not the built modules). Create the bill with Go 1.26.2 or "
            "newer installed.") in out
    assert "Go toolchain missing" not in out


@pytest.mark.story(498)
def test_a_go_line_the_toolchain_meets_gets_no_such_line(bill: Any, go_1222: None) -> None:
    where = Path(os.environ.get("JW_STORY_COZ", "")) / "go"
    if not (where / "go.mod").is_file():
        pytest.fail("JW_STORY_COZ must name the coz clone of the story workflow")
    out = " ".join(bill(where).output.split())
    assert "asks for Go" not in out and "too old" not in out
