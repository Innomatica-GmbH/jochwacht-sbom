"""Gitea #711: the walk read 5 folder levels and left out what lay deeper
without a word. dotnet/iot lost five projects (MjpegStream with
Microsoft.AspNet.WebApi.Client), bullet3 a requirements file. Now it reads
down to tree.MAX_DEPTH, and a folder below that is named, the bill marked
incomplete. Real files of both, at their real paths."""

from __future__ import annotations

from pathlib import Path

from jochwacht_sbom.analyzer.scanner import collect_build_files
from jochwacht_sbom.core import tree
from jochwacht_sbom.sbom.buildoutput import find_build_output
from jochwacht_sbom.sbom.scanner import scan_directory_recursive

FIX = Path(__file__).resolve().parent / "fixtures"
IOT = FIX / "iot_deep_e8765f2"
BULLET = FIX / "bullet3_d3afe76"


def _names(root: Path, **kw: int) -> set[str]:
    return {d.name for d in scan_directory_recursive(root, **kw)}


def test_nuget_project_in_the_sixth_level_is_read() -> None:
    tree.reset_too_deep()
    assert "Microsoft.AspNet.WebApi.Client" in _names(IOT)
    assert tree.too_deep() == []


def test_pip_requirements_in_the_sixth_level_is_read() -> None:
    tree.reset_too_deep()
    assert {"pandas", "tensorflow"} <= _names(BULLET)
    found = {p.name for p, _ in collect_build_files(BULLET)}
    assert "requirements.txt" in found


def test_the_old_limit_left_them_out_and_now_names_the_folder() -> None:
    """The old limit of 5 levels: the packages are missing; now the folder
    the walk did not enter is named, never left out without a word."""
    tree.reset_too_deep()
    assert "Microsoft.AspNet.WebApi.Client" not in _names(IOT, max_depth=5)
    assert "pandas" not in _names(BULLET, max_depth=5)
    assert tree.too_deep() == [
        "examples/pybullet/gym/pybullet_envs/minitaur/actuatornet",
        "src/devices/Media/VideoDevice/samples/MjpegStream",
    ]


def test_build_files_deeper_than_the_limit_are_named() -> None:
    tree.reset_too_deep()
    assert not any(p.name == "requirements.txt"
                   for p, _ in collect_build_files(BULLET, max_depth=6))
    assert tree.too_deep() == ["examples/pybullet/gym/pybullet_envs/minitaur/actuatornet"]


def test_a_link_back_up_is_read_once(tmp_path: Path) -> None:
    """With the limit at MAX_DEPTH, a folder link to the project root inside
    it must not read the tree again on every level."""
    (tmp_path / "a" / "b").mkdir(parents=True)
    (tmp_path / "a" / "b" / "up").symlink_to(tmp_path, target_is_directory=True)
    (tmp_path / "x" / "images").mkdir(parents=True)
    (tmp_path / "x" / "images" / "core.rootfs.manifest").write_text("busybox arm 1.36\n")
    manifests, _ = find_build_output(tmp_path)
    assert [m.name for m in manifests] == ["core.rootfs.manifest"]
    tree.reset_too_deep()
    scan_directory_recursive(tmp_path)
    assert tree.too_deep() == []


def test_the_local_bill_says_incomplete_and_the_upload_names_no_folder() -> None:
    """The folders not read are paths in the customer's folder: in the local
    bill as jochwacht:incomplete, never in what --send uploads."""
    from jochwacht_sbom.payload import CheckStats
    from jochwacht_sbom.sbom_out import build_cyclonedx, upload_doc

    stats = CheckStats(too_deep=["a/b/secret-project"])
    local = build_cyclonedx([], stats, project_name="p")
    assert local["metadata"]["properties"] == [{   # type: ignore[index]
        "name": "jochwacht:incomplete",
        "value": f"folder not read, deeper than {tree.MAX_DEPTH} levels: a/b/secret-project"}]
    assert "secret-project" not in str(upload_doc([], stats))
    assert "properties" not in build_cyclonedx([], CheckStats(), project_name="p")["metadata"]  # type: ignore[operator]
