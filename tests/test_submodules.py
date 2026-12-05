"""#471: .gitmodules and the pinned commit; the edges of the story.

The story (tests/stories/test_story_471.py) runs on the real pico-sdk and
paho.mqtt.cpp; here the cases those trees do not show, in git work trees
built with git itself (a gitlink is an index entry of mode 160000).
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from jochwacht_sbom.cli import main
from jochwacht_sbom.sbom.submodules import version_of_tag

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")

SHA = "0a0452b2c39bdd91e252aef045c115f88f6ca773"


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


def _project(root: Path, url: str, *, git: bool = True) -> Path:
    root.mkdir()
    (root / ".gitmodules").write_text(
        f'[submodule "lwip"]\n\tpath = lib/lwip\n\turl = {url}\n', encoding="utf-8")
    (root / "CMakeLists.txt").write_text("project(fw C)\n", encoding="utf-8")
    if git:
        _git(root, "init", "-q")
        _git(root, "update-index", "--add", "--cacheinfo", f"160000,{SHA},lib/lwip")
    return root


def _run(root: Path) -> tuple[dict[str, Any], str]:
    out = root.parent / "bill.json"
    res = CliRunner().invoke(main, [str(root), "--sbom", str(out)])
    comps = json.loads(out.read_text(encoding="utf-8"))["components"]
    return {c["name"]: c for c in comps}, " ".join(res.output.split())


def _props(comp: dict[str, Any]) -> dict[str, str]:
    return {p["name"]: p["value"] for p in comp.get("properties", [])}


@pytest.mark.parametrize(("tag", "version"), [
    ("STABLE-2_2_0_RELEASE", "2.2.0"), ("STABLE-2_0_3_RELEASE", "2.0.3"),
    ("v2.28.8", "2.28.8"), ("mbedtls-2.28.8", "2.28.8"), ("v1.3.16", "1.3.16"),
    ("v1.7.19", "1.7.19"), ("version-3.46.1", "3.46.1"), ("0.4.9.1", "0.4.9.1"),
    # not a release: no version from it
    ("STABLE-2_2_0_RC1", ""), ("sai-5c17d4eae", ""), ("develop", ""),
])
def test_the_version_a_release_tag_names(tag: str, version: str) -> None:
    assert version_of_tag(tag) == version


def test_without_a_git_work_tree_the_commit_is_unknown_and_said(tmp_path: Path) -> None:
    comps, out = _run(_project(tmp_path / "fw", "https://github.com/lwip-tcpip/lwip.git",
                               git=False))
    assert "version" not in comps["lwip"]
    assert comps["lwip"]["purl"] == "pkg:github/lwip-tcpip/lwip"
    assert _props(comps["lwip"])["jochwacht:version-source"] == \
        "the pinned commit is unknown: no git work tree or no git here"
    assert "submodule lib/lwip (pinned commit unknown)" in out
    assert "declared only as a range" not in out  # an unknown commit is no range


def test_a_pinned_commit_without_tag_is_the_version(tmp_path: Path) -> None:
    comps, out = _run(_project(tmp_path / "fw", "https://github.com/lwip-tcpip/lwip.git"))
    lwip = comps["lwip"]
    assert lwip["version"] == SHA
    assert lwip["purl"] == f"pkg:github/lwip-tcpip/lwip@{SHA}"
    assert _props(lwip)["jochwacht:version-source"] == \
        "the pinned commit; no tag on it is known here"
    assert "submodule lib/lwip" not in out


def test_another_host_stays_out_of_the_purl(tmp_path: Path) -> None:
    comps, _ = _run(_project(tmp_path / "fw", "git@git.example.internal:fw/lwip.git"))
    assert comps["lwip"]["purl"] == f"pkg:generic/lwip@{SHA}"
    assert "example.internal" not in json.dumps(comps)


def test_a_checked_out_submodule_with_its_tag(tmp_path: Path) -> None:
    root = _project(tmp_path / "fw", "https://github.com/lwip-tcpip/lwip.git", git=False)
    sub = root / "lib" / "lwip"
    sub.mkdir(parents=True)
    (sub / "requirements.txt").write_text("sphinx==7.0.0\n", encoding="utf-8")
    _git(sub, "init", "-q")
    _git(sub, "-c", "user.name=t", "-c", "user.email=t@example.invalid",
         "commit", "-q", "--allow-empty", "-m", "release")
    _git(sub, "tag", "STABLE-2_2_0_RELEASE")
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=sub, check=True,
                          capture_output=True, text=True, encoding="utf-8").stdout.strip()
    _git(root, "init", "-q")
    _git(root, "update-index", "--add", "--cacheinfo", f"160000,{head},lib/lwip")
    comps, _ = _run(root)
    assert comps["lwip"]["version"] == "2.2.0"
    assert comps["lwip"]["purl"] == "pkg:github/lwip-tcpip/lwip@STABLE-2_2_0_RELEASE"
    assert "sphinx" not in comps  # the submodule's own files are not the project's


# -- #540: the one folder rule and package managers -------------------------

def _with(root: Path, path: str, url: str) -> Path:
    root.mkdir()
    (root / ".gitmodules").write_text(
        f'[submodule "s"]\n\tpath = {path}\n\turl = {url}\n', encoding="utf-8")
    (root / "CMakeLists.txt").write_text("project(fw C)\n", encoding="utf-8")
    _git(root, "init", "-q")
    _git(root, "update-index", "--add", "--cacheinfo", f"160000,{SHA},{path}")
    return root


@pytest.mark.parametrize(("path", "folder"), [
    ("tests/test_artifacts/git/flask", "tests"),
    ("okhttp-hpacktests/src/test/resources/hpack-test-case", "okhttp-hpacktests/src/test"),
    ("examples/demo", "examples"),
])
def test_a_submodule_below_test_material_is_excluded(
        tmp_path: Path, path: str, folder: str) -> None:
    comps, _ = _run(_with(tmp_path / "p", path, "https://github.com/a/b.git"))
    (comp,) = comps.values()
    assert comp["scope"] == "excluded" and _props(comp)["jochwacht:excluded-folder"] == folder
    assert "jochwacht:not-shipped-reason" not in _props(comp)


def test_a_submodule_of_the_product_stays_required(tmp_path: Path) -> None:
    comps, _ = _run(_with(tmp_path / "p", "lib/lwip", "https://github.com/lwip-tcpip/lwip"))
    assert comps["lwip"].get("scope", "required") == "required"


def test_a_submodule_below_github_is_ci_configuration(tmp_path: Path) -> None:
    from jochwacht_sbom.sbom.scanner import GITHUB_FOLDER_REASON

    comps, _ = _run(_with(tmp_path / "p", ".github/actions/pr-lint-action",
                          "https://github.com/morrisoncole/pr-lint-action.git"))
    props = _props(comps["pr-lint-action"])
    assert comps["pr-lint-action"]["scope"] == "excluded"
    assert props["jochwacht:excluded-folder"] == ".github"
    assert props["jochwacht:not-shipped-reason"] == GITHUB_FOLDER_REASON


@pytest.mark.parametrize("url", ["https://github.com/microsoft/vcpkg.git",
                                 "https://github.com/microsoft/vcpkg",
                                 "git@github.com:microsoft/vcpkg.git"])
def test_vcpkg_as_a_submodule_is_a_tool_by_its_repository(tmp_path: Path, url: str) -> None:
    comps, _ = _run(_with(tmp_path / "p", "external/vcpkg", url))
    (comp,) = comps.values()
    assert comp["scope"] == "excluded"
    assert _props(comp)["jochwacht:not-shipped-reason"] == (
        "package manager vcpkg as a git submodule: a tool to build with, not shipped")


def test_a_relative_url_is_read_against_the_projects_own_remote(tmp_path: Path) -> None:
    # vowpal_wabbit: url = ../../microsoft/vcpkg.git, origin on GitHub
    root = _with(tmp_path / "p", "ext_libs/vcpkg", "../../microsoft/vcpkg.git")
    _git(root, "remote", "add", "origin", "https://github.com/VowpalWabbit/vowpal_wabbit.git")
    comps, _ = _run(root)
    (comp,) = comps.values()
    assert comp["scope"] == "excluded"


@pytest.mark.parametrize("url", ["https://github.com/someone/vcpkg.git",
                                 "https://gitlab.com/microsoft/vcpkg.git"])
def test_a_folder_or_name_vcpkg_alone_is_no_package_manager(tmp_path: Path, url: str) -> None:
    # only the repository decides, never the name or the folder
    comps, _ = _run(_with(tmp_path / "p", "vcpkg", url))
    (comp,) = comps.values()
    assert comp.get("scope", "required") == "required"


def test_a_relative_url_without_a_remote_decides_nothing(tmp_path: Path) -> None:
    comps, _ = _run(_with(tmp_path / "p", "ext_libs/vcpkg", "../../microsoft/vcpkg.git"))
    (comp,) = comps.values()
    assert comp.get("scope", "required") == "required"
