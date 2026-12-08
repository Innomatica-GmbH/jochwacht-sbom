"""#711: the collector read 5 folder levels and left out what lay deeper
without a word, in every ecosystem.

Measured 08.12.2026: on dotnet/iot e8765f2 five projects lie in the 6th
folder level or deeper (MjpegStream, the Ssd13xx samples, OutputSegment);
jochwacht-sbom 0.23.0 did not read them and said nothing. Over 82 real
repositories the deepest folder is 12 levels down, and reading 30 levels
took no longer than 5. Now the walks read 32 levels (tree.MAX_DEPTH); a
folder deeper is named in the closing line and the bill is marked
incomplete.

The real MjpegStream.csproj of dotnet/iot at its real path
(tests/fixtures/iot_deep_e8765f2); bullet3's requirements.txt the same way
for pip, the second ecosystem.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX, valid_cyclonedx

from jochwacht_sbom.core import tree


def _names(b: Any) -> set[str]:
    return {c["name"] for c in b.components}


def _incomplete(b: Any) -> list[str]:
    return [p["value"] for p in b.doc.get("metadata", {}).get("properties", [])
            if p["name"] == "jochwacht:incomplete"]


@pytest.mark.story(711)
def test_iot_project_in_the_sixth_level_is_in_the_bill(tmp_path: Path, bill: Any) -> None:
    proj = tmp_path / "iot"
    shutil.copytree(FIX / "iot_deep_e8765f2", proj)
    b = bill(proj)
    assert b.exit_code == 0, b.output
    assert {"Microsoft.AspNet.WebApi.Client", "Microsoft.Azure.Devices.Client"} <= _names(b)
    assert _incomplete(b) == [] and "levels, not read" not in b.output
    valid_cyclonedx(b.doc)


@pytest.mark.story(711)
def test_bullet3_requirements_in_the_sixth_level_is_in_the_bill(
        tmp_path: Path, bill: Any) -> None:
    proj = tmp_path / "bullet3"
    shutil.copytree(FIX / "bullet3_d3afe76", proj)
    b = bill(proj)
    assert {"pandas", "tensorflow", "gym"} <= _names(b), b.output


@pytest.mark.story(711)
def test_deeper_than_the_limit_is_named_and_the_bill_incomplete(
        tmp_path: Path, bill: Any) -> None:
    """bullet3 at the top, the iot project placed so that MjpegStream lies
    one level below the limit: not read, but named with its path, and the
    bill says so."""
    outer = tmp_path / "mono"
    shutil.copytree(FIX / "bullet3_d3afe76", outer)
    deep = outer.joinpath(*[f"l{i}" for i in range(tree.MAX_DEPTH - 5)])
    shutil.copytree(FIX / "iot_deep_e8765f2", deep)
    b = bill(outer)
    assert "pandas" in _names(b)
    assert "Microsoft.AspNet.WebApi.Client" not in _names(b)
    rel = "/".join([*(f"l{i}" for i in range(tree.MAX_DEPTH - 5)),
                    "src/devices/Media/VideoDevice/samples/MjpegStream"])
    assert _incomplete(b) == [
        f"folder not read, deeper than {tree.MAX_DEPTH} levels: {rel}"]
    assert "Bill incomplete" in b.output and "MjpegStream/ (deeper than" in b.output
    valid_cyclonedx(b.doc)
