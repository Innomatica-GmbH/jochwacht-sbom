"""#302: the tool does what its help says, and its exit code has a reason.

kunde1 and kunde2 (03.12.2026, tool d0051e5): ``--sbom`` said "An existing
file is never silently overwritten", the second run replaced the file;
``--send --dry-run --yes`` ended with exit 120 without a word. In 0.22.0
the same run into ``| head`` said "an internal error … a defect in the
tool" and wrote a diagnosis file into the project. The payload named
``contact_email dry-run@localhost`` (gone since); its product name
``product`` is a stand-in and is now said to be one.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from click.testing import CliRunner

from jochwacht_sbom.cli import main

if TYPE_CHECKING:
    import pytest

ROOT = Path(__file__).resolve().parents[1]


def _app(tmp_path: Path) -> Path:
    app = tmp_path / "app"
    app.mkdir()
    (app / "requirements.txt").write_text("flask==3.0.0\n", encoding="utf-8")
    return app


def _flat(text: str) -> str:
    return " ".join(text.split())


def test_the_help_says_what_a_second_run_does(tmp_path: Path) -> None:
    helped = _flat(CliRunner().invoke(main, ["--help"]).output)
    assert "never silently overwritten" not in helped
    assert ("An SBOM this tool wrote there before is replaced, and the run says so; any "
            "other file is left untouched (exit 1).") in helped
    readme = _flat((ROOT / "README.md").read_text(encoding="utf-8"))
    assert "never silently overwritten" not in readme

    app = _app(tmp_path)
    bill = app / "sbom.cdx.json"
    assert CliRunner().invoke(main, [str(app)]).exit_code == 0
    second = CliRunner().invoke(main, [str(app)])
    assert second.exit_code == 0 and "previous run replaced" in _flat(second.output)

    foreign = app / "theirs.json"
    foreign.write_text('{"metadata": {"tools": [{"name": "syft"}]}}', encoding="utf-8")
    res = CliRunner().invoke(main, [str(app), "--sbom", str(foreign)])
    assert res.exit_code == 1 and "left untouched" in _flat(res.output)
    assert json.loads(foreign.read_text(encoding="utf-8"))["metadata"]["tools"][0][
        "name"] == "syft"
    assert bill.exists()


def _dry_run(app: Path, stdout: int) -> subprocess.CompletedProcess[str]:
    code = "import sys; from jochwacht_sbom.cli import entry; sys.argv[0] = 'x'; entry()"
    return subprocess.run(
        [sys.executable, "-c", code, str(app), "--sbom", str(app.parent / "b.json"),
         "--send", "--dry-run", "--yes"],
        stdout=stdout, stderr=subprocess.PIPE, text=True, check=False, timeout=120,
        env={**os.environ, "PYTHONPATH": str(ROOT / "src")})


def test_a_dry_run_ends_with_exit_0(tmp_path: Path) -> None:
    res = _dry_run(_app(tmp_path), subprocess.PIPE)
    assert res.returncode == 0, res.stderr
    assert "nothing was sent" in _flat(res.stderr)


def test_a_reader_closing_the_output_early_is_said_and_no_defect(tmp_path: Path) -> None:
    app = _app(tmp_path)
    read_end, write_end = os.pipe()
    os.close(read_end)                       # as "| head" does after its lines
    try:
        res = _dry_run(app, write_end)
    finally:
        os.close(write_end)
    err = _flat(res.stderr)
    assert res.returncode == 1, err
    # the reason in the system's words: "Broken pipe" on Linux, other on Windows
    assert "the SBOM of --dry-run could not be written to the standard output (" in err
    assert "its reader closed it early (a pipe into head?) or the device is full" in err
    assert "defect" not in err and "Exception ignored" not in err
    assert not (app / "jochwacht-sbom-diagnosis.json").exists()


def test_the_stand_in_product_name_is_said_to_be_one(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("JOCHWACHT_PRODUCT", raising=False)
    app = _app(tmp_path)
    res = CliRunner().invoke(main, [str(app), "--send", "--dry-run", "--yes"])
    assert res.exit_code == 0
    assert ('metadata.component.name "product" stands in for the product: the build names '
            'none and no --product is given') in _flat(res.output)
    named = CliRunner().invoke(main, [str(app), "--send", "--dry-run", "--yes",
                                      "--product", "fw"])
    assert named.exit_code == 0 and "stands in" not in named.output
    assert "localhost" not in named.output and "contact_email" not in named.output
