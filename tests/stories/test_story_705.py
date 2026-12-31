"""#705 (S7 of epic #706): run the tool after the build; docs/build-folder.md
says what that adds, measured, and the CI examples run it that way.

The same real sources once without and once with their build folder:
mosquitto 6e68a2b built with vcpkg (story 702) and openvpn 7812694
configured with Autoconf (story 704). The numbers are that page's table;
a change of either side fails here. The three examples in docs/ci were run
on the real build of mosquitto (ticket #705); here their order and their
handling of the key are checked.
"""

from __future__ import annotations

import re
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml
from storykit import FIX, props
from test_story_704 import PKG_CONFIG, SYSROOT, _place

ROOT = Path(__file__).resolve().parents[2]
CI = ROOT / "docs" / "ci"


def _counts(run: Any) -> tuple[int, int, int, int]:
    """In the product, of these without a version, versions with the build's
    evidence, not in the build."""
    ship = [c for c in run.components if c.get("scope") != "excluded"]
    return (len(ship), sum(1 for c in ship if not c.get("version")),
            sum(1 for c in run.components if "jochwacht:evidence:version" in props(c)),
            sum(1 for c in run.components if "jochwacht:not-in-build" in props(c)))


def _readme_row(project: str) -> tuple[tuple[int, ...], tuple[int, ...]]:
    text = (ROOT / "docs" / "build-folder.md").read_text(encoding="utf-8")
    row = next(line for line in text.splitlines() if line.startswith(f"| {project} "))
    before, after = row.split("|")[3:5]
    return (tuple(int(n) for n in re.findall(r"\d+", before)),
            tuple(int(n) for n in re.findall(r"\d+", after)))


@pytest.fixture(autouse=True)
def _no_host_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    """The versions of this machine's installed packages (sysresolve) differ
    from machine to machine (p11-kit-1 0.25.3 here, none on the runner) and
    are not what the build folder adds: off on both sides, as the README says."""
    from jochwacht_sbom.sbom import sysresolve
    monkeypatch.setattr(sysresolve, "resolve_system_libraries", lambda deps: 0)


def _both(bill: Any, tmp_path: Path, fixture: str) -> tuple[Any, Any]:
    without = tmp_path / "without"
    shutil.copytree(FIX / fixture, without)
    shutil.rmtree(without / "build")
    built = tmp_path / "built"
    shutil.copytree(FIX / fixture, built)
    if fixture.startswith("openvpn"):
        shutil.copytree(SYSROOT, tmp_path / "sysroot")
        _place(built / "build" / "config.log", tmp_path / "sysroot")
    return bill(without), bill(built)


@pytest.mark.story(705)
def test_mosquitto_before_and_after_the_build_as_the_readme_says(
        bill: Any, tmp_path: Path) -> None:
    without, built = _both(bill, tmp_path, "mosquitto_6e68a2b_vcpkg")
    assert without.exit_code == built.exit_code == 0
    assert _counts(without) == (16, 16, 0, 0)
    assert _counts(built) == (11, 4, 8, 4)
    readme = _readme_row("mosquitto 6e68a2b")
    assert readme == ((16, 16), (11, 4, 8, 4)), readme


@pytest.mark.story(705)
@pytest.mark.skipif(PKG_CONFIG is None or sys.platform == "win32",
                    reason="pkg-config of this machine")
def test_openvpn_before_and_after_the_build_as_the_readme_says(
        bill: Any, tmp_path: Path) -> None:
    without, built = _both(bill, tmp_path, "openvpn_7812694_configure")
    assert _counts(without) == (13, 13, 0, 0)
    assert _counts(built) == (13, 11, 2, 1)
    assert _readme_row("openvpn 7812694") == ((13, 13), (13, 11, 2, 1))


def _shell(example: str) -> list[str]:
    """The shell lines of an example in the order the CI system runs them."""
    text = (CI / example).read_text(encoding="utf-8")
    if example == "github-actions.yml":
        steps = yaml.safe_load(text)["jobs"]["sbom"]["steps"]
        return [s["run"] for s in steps if "run" in s]
    if example == "gitlab-ci.yml":
        return list(yaml.safe_load(text)["sbom"]["script"])
    return re.findall(r"sh '''(.*?)'''", text, re.S)


@pytest.mark.story(705)
@pytest.mark.parametrize("example", ["github-actions.yml", "gitlab-ci.yml", "Jenkinsfile"])
def test_each_example_runs_the_tool_after_the_build(example: str) -> None:
    lines = "\n".join(_shell(example))
    def at(call: str) -> int:
        found = re.search(r'jochwacht-sbom"? \. ' + re.escape(call), lines)
        assert found, (example, call)
        return found.start()

    tool = at("--sbom sbom.cdx.json")
    assert lines.index("cmake --build build") < tool      # after the build
    assert at("--send --yes") > tool
    # the tool is installed outside the scanned folder, never into it
    venv = re.search(r"python3 -m venv (\S+)", lines)
    assert venv and venv.group(1).strip('"').startswith(("$RUNNER_TEMP", "/tmp", "$WORKSPACE@tmp"))
    # the key only from the CI system's secrets, never written into the file
    assert "--api-key" not in lines and not re.search(r"JOCHWACHT_API_KEY=\S", lines)
    # the version sent: exactly one of release (tag) and branch
    assert "JOCHWACHT_RELEASE=" in lines and "JOCHWACHT_BRANCH=" in lines
