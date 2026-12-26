"""No commit names an AI as its co-author (.github/check_coauthors.py), and nothing is
built or published from a history that has one."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
SCRIPT = ROOT / ".github" / "check_coauthors.py"
WORKFLOWS = ROOT / ".github" / "workflows"


class Repo:
    """A throwaway repository: no such commit may ever reach the public one."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.git("init", "-q", "-b", "main")
        self.commit("first")

    def git(self, *args: str) -> str:
        return subprocess.run(
            ["git", "-c", "user.name=a", "-c", "user.email=a@example.org", *args],
            cwd=self.folder, check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, message: str) -> str:
        self.git("commit", "-q", "--allow-empty", "-m", message)
        return self.git("rev-parse", "--short", "HEAD")

    def check(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([sys.executable, str(SCRIPT), *args], cwd=self.folder,
                              check=False, capture_output=True, text=True)


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    return Repo(tmp_path)


@pytest.mark.parametrize("line", [
    "Co-Authored-By: Claude Opus <noreply@anthropic.com>",
    "co-authored-by: CLAUDE",
    "CO-AUTHORED-BY: copilot <1@users.noreply.github.com>",
    "Co-authored-by: Someone <bot@openai.com>",
])
def test_an_ai_as_co_author_is_red_and_named(repo: Repo, line: str) -> None:
    bad = repo.commit(f"work\n\nwhy\n\n{line}")
    repo.commit("a later commit does not hide it")
    done = repo.check()
    assert done.returncode == 1
    assert f"{bad} work: {line}" in done.stdout


@pytest.mark.parametrize("message", [
    "work",
    "work\n\nCo-Authored-By: Ada Lovelace <ada@example.org>",
    "work\n\nThe trailer Co-Authored-By is forbidden for Claude",
])
def test_no_co_author_or_a_human_one_is_green(repo: Repo, message: str) -> None:
    repo.commit(message)
    assert repo.check().returncode == 0


def test_a_commit_that_comes_in_with_a_merge_is_found(repo: Repo) -> None:
    repo.git("checkout", "-q", "-b", "side")
    bad = repo.commit("side\n\nCo-Authored-By: Claude")
    repo.git("checkout", "-q", "main")
    repo.commit("other")
    assert repo.check().returncode == 0
    repo.git("merge", "-q", "--no-ff", "--no-edit", "side")
    assert bad in repo.check().stdout


def test_a_shallow_clone_is_no_green(repo: Repo, tmp_path: Path) -> None:
    repo.commit("second")
    repo.git("clone", "-q", "--depth", "1", f"file://{repo.folder}", str(tmp_path / "shallow"))
    repo.folder = tmp_path / "shallow"
    assert repo.check().returncode == 2


@pytest.mark.parametrize(("workflow", "job"), [("tests.yml", "commits"), ("publish.yml", "gate")])
def test_the_workflow_asks_with_the_whole_history(workflow: str, job: str) -> None:
    text = (WORKFLOWS / workflow).read_text(encoding="utf-8")
    steps = text.split(f"\n  {job}:\n", 1)[1]
    asked = steps.index("run: python3 .github/check_coauthors.py")
    assert "fetch-depth: 0" in steps[:asked]
    assert steps.index("- run:") + 2 == asked  # before anything is installed or built


def test_everything_that_publishes_waits_for_the_gate() -> None:
    text = (WORKFLOWS / "publish.yml").read_text(encoding="utf-8")
    jobs = text.split("\njobs:\n", 1)[1]
    names = [line[2:-1] for line in jobs.splitlines()
             if line.startswith("  ") and line[2:3].isalpha() and line.endswith(":")]
    assert names[0] == "gate"
    for name in names[1:]:
        assert "    needs:" in jobs.split(f"  {name}:\n", 1)[1].split("\n    steps:", 1)[0], name
