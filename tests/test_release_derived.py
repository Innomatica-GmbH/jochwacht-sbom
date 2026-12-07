"""The version the content states is a hint, never the version of a send.

#630 (Ivan, 07.12.2026): --send needs exactly one of --release and --branch;
nothing is derived for an upload, not even the one git tag on HEAD. Without
--send the version the content states (the one git tag on HEAD, else the
product version of a build when it is not a tool default) is shown and
labels the local bill (release_label.py, coordination 13.11.2026). A tool
default (Buildroot's own version, Yocto's PV "1.0") is never taken.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
from click.testing import CliRunner
from test_build_hebel import _tree
from test_send_status import KEY, result

from jochwacht_sbom import api
from jochwacht_sbom.cli import main

if TYPE_CHECKING:
    from jochwacht_sbom.api import UploadVersion

EXCERPT = Path(__file__).parent / "fixtures" / "yocto_scarthgap4_excerpt"
ENV = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
       "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
       "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git builds the test repos")


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, env=ENV, capture_output=True)


def _tagged(proj: Path, *tags: str) -> None:
    _git(proj, "init", "-q", "-b", "main")
    _git(proj, "add", "-A")
    _git(proj, "commit", "-q", "-m", "c")
    for tag in tags:
        _git(proj, "tag", tag)


def _python(tmp_path: Path) -> Path:
    proj = tmp_path / "repo"
    proj.mkdir()
    (proj / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    return proj


def _buildroot(tmp_path: Path, product_version: str) -> Path:
    root = _tree(tmp_path / "br")
    sbom = root / "output" / "legal-info" / "buildroot.cdx.json"
    doc = json.loads(sbom.read_text(encoding="utf-8"))
    doc["metadata"]["component"].update(name="steuergeraet", version=product_version)
    sbom.write_text(json.dumps(doc), encoding="utf-8")
    (root / "output" / ".config").write_text(
        "#\n# Automatically generated file; DO NOT EDIT.\n"
        "# Buildroot 2025.08.2 Configuration\n#\nBR2_HAVE_DOT_CONFIG=y\n", encoding="utf-8")
    return root


def _send(proj: Path, monkeypatch: Any, *args: str) -> tuple[Any, list[dict[str, Any]]]:
    calls: list[dict[str, Any]] = []

    def upload(self: Any, sbom: bytes, *, product: str,
               version: UploadVersion) -> dict[str, Any]:
        calls.append({"sbom": sbom, "release": version.label, "kind": version.kind,
                      "commit": version.commit})
        return result(label=version.label, kind=version.kind)

    monkeypatch.setattr(api.Client, "upload", upload)
    monkeypatch.setenv("JOCHWACHT_API_KEY", KEY)
    monkeypatch.delenv(api.RELEASE_ENV, raising=False)
    res = CliRunner().invoke(main, [str(proj), "--send", "--yes", *args])
    return res, calls


def _out(res: Any) -> str:
    return " ".join(res.output.split())


def _look(proj: Path, monkeypatch: Any) -> tuple[Any, dict[str, Any]]:
    """A run without --send: the output and the local bill's product."""
    monkeypatch.delenv(api.RELEASE_ENV, raising=False)
    res = CliRunner().invoke(main, [str(proj)])
    bill = json.loads((proj / "sbom.cdx.json").read_text(encoding="utf-8"))
    return res, bill["metadata"]["component"]


@needs_git
def test_the_tag_on_head_is_never_the_version_of_a_send(tmp_path: Path,
                                                        monkeypatch: Any) -> None:
    proj = _python(tmp_path)
    _tagged(proj, "v1.4.2")
    res, calls = _send(proj, monkeypatch)
    assert res.exit_code == 1 and calls == []
    assert "--release" in _out(res) and "--branch" in _out(res)
    assert "Nothing was sent" in _out(res)
    assert not (proj / "sbom.cdx.json").exists()     # refused before scanning


@needs_git
def test_without_send_the_tag_on_head_is_a_hint_and_labels_the_bill(
    tmp_path: Path, monkeypatch: Any,
) -> None:
    proj = _python(tmp_path)
    _tagged(proj, "v1.4.2")
    res, product = _look(proj, monkeypatch)
    assert res.exit_code == 0, res.output
    assert ("Found version v1.4.2 in the git tag on the current commit; it labels this "
            "bill. --send needs --release or --branch.") in _out(res)
    assert product["version"] == "v1.4.2"     # a project without its own version


@needs_git
def test_the_commit_still_comes_from_the_scanned_git(tmp_path: Path, monkeypatch: Any) -> None:
    proj = _python(tmp_path)
    _tagged(proj, "v1.4.2")
    res, calls = _send(proj, monkeypatch, "--release", "v1.4.2")
    assert res.exit_code == 0, res.output
    head = subprocess.run(["git", "-C", str(proj), "rev-parse", "HEAD"], check=True, env=ENV,
                          capture_output=True, text=True).stdout.strip()
    assert [(c["release"], c["kind"], c["commit"]) for c in calls] == [("v1.4.2", "tag", head)]
    assert "Found version" not in _out(res)


@needs_git
def test_several_tags_on_head_do_not_matter_with_release(tmp_path: Path,
                                                         monkeypatch: Any) -> None:
    proj = _python(tmp_path)
    _tagged(proj, "v1.0", "stable")
    res, calls = _send(proj, monkeypatch, "--release", "1.0")
    assert res.exit_code == 0, res.output
    assert [(c["release"], c["kind"]) for c in calls] == [("1.0", "tag")]


def test_the_customers_buildroot_version_is_a_hint_only(tmp_path: Path,
                                                        monkeypatch: Any) -> None:
    root = _buildroot(tmp_path, "3.2.0")
    res, calls = _send(root, monkeypatch)
    assert res.exit_code == 1 and calls == []
    res, product = _look(root, monkeypatch)
    assert "Found version 3.2.0 in the Buildroot build" in _out(res)


def test_buildroots_own_version_is_never_taken(tmp_path: Path, monkeypatch: Any) -> None:
    res, product = _look(_buildroot(tmp_path, "2025.08.2"), monkeypatch)
    assert res.exit_code == 0, res.output
    assert "Found version" not in _out(res)
    assert not any(p["name"] == "jochwacht:release-label" for p in product.get("properties", []))


def test_yoctos_default_pv_is_never_taken(tmp_path: Path, monkeypatch: Any) -> None:
    proj = tmp_path / "y"
    shutil.copytree(EXCERPT, proj / "build", symlinks=True)
    res, _product = _look(proj, monkeypatch)
    assert res.exit_code == 0, res.output
    assert "Found version" not in _out(res)


def test_a_tag_over_100_characters_is_refused_never_shortened(
    tmp_path: Path, monkeypatch: Any,
) -> None:
    res, calls = _send(_python(tmp_path), monkeypatch, "--release", "v" * 101)
    assert res.exit_code == 1 and calls == []
    assert "100" in _out(res)


def test_the_local_bill_keeps_the_version_the_build_states(
    tmp_path: Path, monkeypatch: Any,
) -> None:
    """sicherheit-2 on 2cfd184: the label must not overwrite the build's own
    evidence in the local bill; it stands beside it. The upload carries the
    label as the version."""
    proj = tmp_path / "y"
    shutil.copytree(EXCERPT, proj / "build", symlinks=True)
    res, calls = _send(proj, monkeypatch, "--release", "7.7.7")
    assert res.exit_code == 0, res.output
    local = json.loads((proj / "sbom.cdx.json").read_text(encoding="utf-8"))
    meta = local["metadata"]["component"]
    assert (meta["name"], meta["version"]) == ("core-image-minimal", "1.0")
    assert {"name": "jochwacht:release-label", "value": "7.7.7"} in meta["properties"]
    assert json.loads(calls[0]["sbom"])["metadata"]["component"]["version"] == "7.7.7"


def test_the_help_names_release_and_branch_and_no_kind_option() -> None:
    res = CliRunner().invoke(main, ["--help"])
    help_text = " ".join(res.output.split())
    assert "--send needs exactly one of --release and --branch" in help_text
    assert "JOCHWACHT_BRANCH" in help_text
    assert not any("kind" in (p.name or "") for p in main.params)
