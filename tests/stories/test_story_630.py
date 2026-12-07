"""story(630): the version of a send is always named, release or branch.

Rolle: jochwacht-sbom, the collector's command line, as a manufacturer uses
it at hand and in CI.
Ziel: a send never mixes up a release and a running state; nothing is
guessed (Ivan, 07.12.2026).
Kontext: --send needs exactly one of --release <version> (kind tag) and
--branch <name> (kind branch, replaced by every upload); JOCHWACHT_RELEASE
and JOCHWACHT_BRANCH count as the options. The API is unchanged: it takes
the label (X-Version) and its kind (X-Version-Kind). A version the content
states (a git tag on HEAD) is never the version of a send.
Lieferung: these stories over the real path: the command line, TLS and HTTP
to a local https server (https_server of test_send_status) that records what
arrives; the project is a real one (faker_cxx_aba5706, SOURCE.md).
Abnahme: green in the story workflow (story=630); red without the change.
Grenzen: several repositories with --release is #606's (its branch carries
that story, after v0.23.0).
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner
from storykit import FIX
from test_send_status import KEY, https_server  # noqa: F401 — the fixture

from jochwacht_sbom.cli import main

pytestmark = pytest.mark.story(630)

GIT = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
       "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
       "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}


def _project(tmp_path: Path, name: str = "faker") -> Path:
    proj = tmp_path / name
    shutil.copytree(FIX / "faker_cxx_aba5706", proj)
    return proj


def _send(proj: Path, server: Any, *args: str, env: dict[str, str] | None = None) -> Any:
    base, cert, _seen = server
    full = {"JOCHWACHT_API_KEY": KEY, "JOCHWACHT_API_URL": base, "SSL_CERT_FILE": str(cert),
            "JOCHWACHT_PRODUCT": "fw", "JOCHWACHT_RELEASE": "", "JOCHWACHT_BRANCH": "",
            **(env or {})}
    return CliRunner().invoke(main, [str(proj), "--send", "--yes", *args], env=full)


def _arrived(server: Any) -> list[tuple[str, str]]:
    return [(s["version"], s["kind"]) for s in server[2] if s["path"] == "/v1/sbom-uploads"]


def _flat(res: Any) -> str:
    return " ".join(res.output.split())


def test_a_release_is_sent_as_a_release(tmp_path: Path, https_server: Any) -> None:  # noqa: F811
    """Als Entwickler sende ich ein Release mit --release 3.3.3, damit es als
    festes Release (tag) geprüft wird."""
    res = _send(_project(tmp_path), https_server, "--release", "3.3.3")
    assert res.exit_code == 0, res.output
    assert _arrived(https_server) == [("3.3.3", "tag")]


def test_a_branch_is_sent_as_a_running_state(tmp_path: Path,
                                             https_server: Any) -> None:  # noqa: F811
    """Als Entwickler sende ich meinen laufenden Stand mit --branch, damit
    jedes Upload ihn ersetzt; in CI aus JOCHWACHT_BRANCH."""
    proj = _project(tmp_path)
    res = _send(proj, https_server, "--branch", "bugfix/test123")
    assert res.exit_code == 0, res.output
    res = _send(proj, https_server, env={"JOCHWACHT_BRANCH": "develop"})
    assert res.exit_code == 0, res.output
    assert _arrived(https_server) == [("bugfix/test123", "branch"), ("develop", "branch")]


@pytest.mark.parametrize(("args", "env", "words"), [
    (["--release", "3.3.3", "--branch", "develop"], {}, "name exactly one"),
    ([], {"JOCHWACHT_RELEASE": "3.3.3", "JOCHWACHT_BRANCH": "develop"}, "name exactly one"),
    (["--release", "3.3.3"], {"JOCHWACHT_BRANCH": "develop"}, "name exactly one"),
    ([], {}, "--send needs the version you send"),
    (["--dry-run"], {}, "--send needs the version you send"),
])
def test_both_or_neither_stops_before_anything_is_read(
        tmp_path: Path, https_server: Any,  # noqa: F811
        args: list[str], env: dict[str, str], words: str) -> None:
    """Als Entwickler bekomme ich bei beidem oder keinem einen klaren Abbruch,
    damit nie eine falsche Version gesendet wird."""
    proj = _project(tmp_path)
    res = _send(proj, https_server, *args, env=env)
    assert res.exit_code == 1, res.output
    assert words in _flat(res) and "Nothing was sent" in _flat(res)
    assert https_server[2] == []                          # nothing reached the server
    assert not (proj / "sbom.cdx.json").exists()          # nothing was read or written


@pytest.mark.skipif(shutil.which("git") is None, reason="git builds the tagged repository")
def test_a_tagged_commit_is_two_pipelines(tmp_path: Path, https_server: Any) -> None:  # noqa: F811
    """Als Betreiber einer CI bekomme ich für einen getaggten Commit zwei
    Versionen: die Tag-Pipeline sendet --release, die Branch-Pipeline
    --branch. Der Tag allein sendet nichts."""
    proj = _project(tmp_path)
    for step in (["init", "-q", "-b", "main"], ["add", "-A"], ["commit", "-q", "-m", "c"],
                 ["tag", "v3.3.3"]):
        subprocess.run(["git", "-C", str(proj), *step], check=True, env=GIT,
                       capture_output=True)
    alone = _send(proj, https_server)
    assert alone.exit_code == 1 and "--send needs the version you send" in _flat(alone)
    tag = _send(proj, https_server, env={"JOCHWACHT_RELEASE": "v3.3.3"})      # tag pipeline
    branch = _send(proj, https_server, env={"JOCHWACHT_BRANCH": "main"})       # branch pipeline
    assert (tag.exit_code, branch.exit_code) == (0, 0), tag.output + branch.output
    assert _arrived(https_server) == [("v3.3.3", "tag"), ("main", "branch")]
