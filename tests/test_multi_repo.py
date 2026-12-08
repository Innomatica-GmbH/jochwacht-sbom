"""#606: several repositories make one bill (the story runs on paho C/C++).

What the story does not reach: the origin as it may leave the house, a
folder named twice or inside another, names without an origin, a folder
without git, the release from the environment, the upload copy."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
from click.testing import CliRunner

from jochwacht_sbom.cli import main
from jochwacht_sbom.multi_repo import origin_url

NO_ENV = {"JOCHWACHT_RELEASE": "", "JOCHWACHT_VERSION": "", "JOCHWACHT_BRANCH": ""}


@pytest.mark.parametrize(("given", "written"), [
    ("https://user:secret@git.example.com/acme/fw.git", "https://git.example.com/acme/fw.git"),
    ("https://x-access-token:ghs_abc@github.com/a/b.git?x=1#f", "https://github.com/a/b.git"),
    ("git@github.com:acme/web.git", "ssh://github.com/acme/web.git"),
    ("ssh://git@host.example:2222/a/b.git", "ssh://host.example:2222/a/b.git"),
    ("/home/me/src/fw", ""),
    ("file:///home/me/src/fw", ""),
    ("../fw", ""),
    ("C:/work/fw", ""),
])
def test_the_origin_carries_no_secret_and_no_local_path(given: str, written: str) -> None:
    assert origin_url(given) == written


def _repo(where: Path, files: dict[str, str], tag: str = "", origin: str = "") -> Path:
    where.mkdir(parents=True)
    for name, text in files.items():
        (where / name).write_text(text, encoding="utf-8")
    git = ["git", "-C", str(where), "-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "add", "."], check=True)
    subprocess.run([*git, "commit", "-qm", "x"], check=True)
    if tag:
        subprocess.run([*git, "tag", tag], check=True)
    if origin:
        subprocess.run([*git, "remote", "add", "origin", origin], check=True)
    return where


CONAN = {"conanfile.txt": "[requires]\nzlib/1.3.1\n"}
NPM = {"package.json": '{"name": "web"}',
       "package-lock.json": '{"name": "web", "lockfileVersion": 3, "packages": '
                            '{"": {"name": "web"}, "node_modules/left-pad": {"version": "1.3.0"}}}'}


def _run(tmp_path: Path, *args: str, env: dict[str, str] | None = None):  # noqa: ANN202
    out = tmp_path / "bill.cdx.json"
    res = CliRunner().invoke(main, [*args, "--sbom", str(out)], env={**NO_ENV, **(env or {})})
    return res, (json.loads(out.read_text(encoding="utf-8")) if out.exists() else {})


def test_a_folder_twice_or_inside_another_is_refused(tmp_path: Path) -> None:
    a = _repo(tmp_path / "a", CONAN)
    _repo(a / "inner", NPM)
    for args in ((str(a), str(a)), (str(a), str(a / "inner"))):
        res, doc = _run(tmp_path, *args, "--release", "1")
        assert res.exit_code == 1 and doc == {}
        assert "read twice" in " ".join(res.output.split())


def test_names_without_an_origin_and_a_folder_without_git(tmp_path: Path) -> None:
    one = _repo(tmp_path / "one", NPM, tag="v1")            # package.json names it "web"
    two = _repo(tmp_path / "two", {"package.json": '{"name": "web"}', **{
        "package-lock.json": NPM["package-lock.json"]}})     # "web" again, no tag
    plain = tmp_path / "plain"
    plain.mkdir()
    (plain / "conanfile.txt").write_text(CONAN["conanfile.txt"], encoding="utf-8")
    res, doc = _run(tmp_path, str(one), str(two), str(plain), "--release", "2.0")
    assert res.exit_code == 0, res.output
    parts = doc["metadata"]["component"]["components"]
    assert [p["name"] for p in parts] == ["web", "web-2", "repo-3"]   # never the folder
    assert parts[0]["version"] == "v1"
    assert len(parts[1]["version"]) == 40                  # no tag: the commit
    assert "version" not in parts[2] and "properties" not in parts[2]
    assert "repo-3: no git repository read in its folder" in " ".join(res.output.split())


def test_the_release_from_the_environment_counts(tmp_path: Path) -> None:
    a, b = _repo(tmp_path / "a", CONAN, tag="v1"), _repo(tmp_path / "b", NPM, tag="v2")
    res, doc = _run(tmp_path, str(a), str(b), env={"JOCHWACHT_RELEASE": "5.0"})
    assert res.exit_code == 0, res.output
    assert doc["metadata"]["component"]["version"] == "5.0"


def test_the_version_is_one_of_release_and_branch_as_for_send(tmp_path: Path) -> None:
    """#630 on main: a running state is named with --branch; neither or both: no bill."""
    a, b = _repo(tmp_path / "a", CONAN, tag="v1"), _repo(tmp_path / "b", NPM, tag="v2")
    res, doc = _run(tmp_path, str(a), str(b), "--branch", "develop")
    assert res.exit_code == 0, res.output
    assert doc["metadata"]["component"]["version"] == "develop"
    for extra in ((), ("--release", "3", "--branch", "develop")):
        (tmp_path / "bill.cdx.json").unlink(missing_ok=True)
        res, doc = _run(tmp_path, str(a), str(b), *extra)
        assert res.exit_code == 1 and doc == {}, (extra, res.output)


def test_one_build_folder_for_several_repositories_is_refused(tmp_path: Path) -> None:
    """--build-dir names one repository's build folder; it would count in each."""
    a, b = _repo(tmp_path / "a", CONAN, tag="v1"), _repo(tmp_path / "b", NPM, tag="v2")
    build = tmp_path / "build"
    build.mkdir()
    res, doc = _run(tmp_path, str(a), str(b), "--release", "3", "--build-dir", str(build))
    assert res.exit_code == 1 and doc == {}
    assert "--build-dir names the build folder of one repository" in " ".join(
        res.output.split())


def test_the_upload_copy_holds_the_parts_and_flat_components(tmp_path: Path) -> None:
    a = _repo(tmp_path / "a", CONAN, tag="v1", origin="https://u:p@git.example.com/x/fw.git")
    b = _repo(tmp_path / "b", NPM, tag="v2")
    out = tmp_path / "upload.json"
    res = CliRunner().invoke(main, [str(a), str(b), "--release", "3", "--product", "gw",
                                    "--output", str(out)], env=NO_ENV)
    assert res.exit_code == 0, res.output
    doc = json.loads(out.read_text(encoding="utf-8"))
    product = doc["metadata"]["component"]
    assert (product["name"], product["version"]) == ("gw", "3")
    assert [(p["name"], p["version"]) for p in product["components"]] == [
        ("fw", "v1"), ("web", "v2")]
    assert b"p@" not in out.read_bytes()
    assert {c["name"]: {p["name"]: p["value"] for p in c["properties"]}["jochwacht:repo"]
            for c in doc["components"]} == {"zlib": "fw", "left-pad": "web"}


def test_one_folder_stays_as_it_was(tmp_path: Path) -> None:
    a = _repo(tmp_path / "a", CONAN, tag="v1")
    res, doc = _run(tmp_path, str(a))
    assert res.exit_code == 0, res.output
    assert "components" not in doc["metadata"]["component"]
    assert all("jochwacht:repo" not in {p["name"] for p in c.get("properties", [])}
               for c in doc["components"])
