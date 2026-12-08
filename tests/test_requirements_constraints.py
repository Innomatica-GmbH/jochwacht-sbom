"""#511: which requirements files are constraints files."""

from __future__ import annotations

from pathlib import Path

from jochwacht_sbom.sbom.requirement_files import RequirementFiles
from jochwacht_sbom.sbom.scanner import requirement_lines


def _constraints_files(folder, entries):
    return RequirementFiles.constraints(folder, entries, requirement_lines)


def _make(folder: Path, files: dict[str, str]) -> list[Path]:
    out = []
    for name, text in files.items():
        (folder / name).write_text(text, encoding="utf-8")
        if name != "requirements.txt":
            out.append(folder / name)
    return out


def test_by_name(tmp_path: Path) -> None:
    entries = _make(tmp_path, {"requirements-constraints.txt": "a==1\n",
                               "requirements-dev.txt": "b==1\n",
                               "requirements_constraint.txt": "c==1\n"})
    assert {p.name for p in _constraints_files(tmp_path, entries)} == {
        "requirements-constraints.txt", "requirements_constraint.txt"}


def test_by_a_c_line_and_no_r_line(tmp_path: Path) -> None:
    (tmp_path / "requirements").mkdir()
    folder = tmp_path / "requirements"
    entries = _make(folder, {"base.txt": "-c pins.txt\nrequests\n", "pins.txt": "requests==2\n",
                             "dev.txt": "-r base.txt\npytest\n"})
    assert {p.name for p in _constraints_files(folder, entries)} == {"pins.txt"}


def test_a_file_installed_with_r_is_no_constraints_file(tmp_path: Path) -> None:
    entries = _make(tmp_path, {"requirements.txt": "-c requirements-pins.txt\n"
                                                   "-r requirements-pins.txt\n",
                               "requirements-pins.txt": "a==1\n"})
    assert _constraints_files(tmp_path, entries) == set()
