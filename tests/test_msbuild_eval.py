"""#693: the rules of the literal MSBuild evaluation, one case each."""

from __future__ import annotations

from pathlib import Path

from jochwacht_sbom.sbom.msbuild_eval import MSBuildProject


def _project(folder: Path, body: str, name: str = "App.csproj") -> Path:
    f = folder / name
    f.write_text(f'<Project Sdk="Microsoft.NET.Sdk">{body}</Project>', encoding="utf-8")
    return f


def _refs(path: Path, root: Path) -> dict[str, tuple[str, str]]:
    return {r.name: (r.raw, r.condition) for r in MSBuildProject(path, root).references()}


def test_a_property_set_once_gives_the_version(tmp_path: Path) -> None:
    (tmp_path / "Directory.Build.props").write_text(
        "<Project><PropertyGroup><LogVer>3.0.3</LogVer></PropertyGroup></Project>")
    f = _project(tmp_path, '<ItemGroup><PackageReference Include="log4net" '
                           'Version="$(LogVer)" /></ItemGroup>')
    assert _refs(f, tmp_path)["log4net"] == ("3.0.3", "")


def test_default_pattern_keeps_the_first_value(tmp_path: Path) -> None:
    f = _project(tmp_path, "<PropertyGroup><V>1.0.0</V></PropertyGroup>"
                           "<PropertyGroup><V Condition=\"'$(V)' == ''\">2.0.0</V></PropertyGroup>"
                           '<ItemGroup><PackageReference Include="A" Version="$(V)" /></ItemGroup>')
    assert _refs(f, tmp_path)["A"][0] == "1.0.0"


def test_a_conditional_property_is_unknown(tmp_path: Path) -> None:
    f = _project(tmp_path, "<PropertyGroup><V>1.0.0</V>"
                           "<V Condition=\"'$(Configuration)' == 'Debug'\">2.0.0</V>"
                           "</PropertyGroup>"
                           '<ItemGroup><PackageReference Include="A" Version="$(V)" /></ItemGroup>')
    assert _refs(f, tmp_path)["A"][0] == "$(V)"


def test_choose_makes_its_items_conditional(tmp_path: Path) -> None:
    f = _project(tmp_path, "<Choose><When Condition=\"'$(TargetFramework)' == 'net48'\">"
                           '<ItemGroup><PackageReference Include="A" Version="1.0.0" />'
                           "</ItemGroup></When><Otherwise><ItemGroup>"
                           '<PackageReference Include="B" Version="2.0.0" />'
                           "</ItemGroup></Otherwise></Choose>")
    refs = _refs(f, tmp_path)
    assert refs["A"] == ("1.0.0", "'$(TargetFramework)' == 'net48'")
    assert refs["B"] == ("2.0.0", "none of: '$(TargetFramework)' == 'net48'")


def test_an_import_out_of_the_scanned_folder_is_not_followed(tmp_path: Path) -> None:
    (tmp_path / "outside.props").write_text(
        '<Project><ItemGroup><PackageReference Include="X" Version="1.0.0" />'
        "</ItemGroup></Project>")
    inner = tmp_path / "repo"
    inner.mkdir()
    f = _project(inner, '<Import Project="../outside.props" />')
    p = MSBuildProject(f, inner)
    assert p.references() == []
    assert "outside the scanned folder" in p.not_followed[0][1]


def test_an_import_cycle_ends(tmp_path: Path) -> None:
    (tmp_path / "a.props").write_text('<Project><Import Project="b.props" /></Project>')
    (tmp_path / "b.props").write_text(
        '<Project><Import Project="a.props" /><ItemGroup>'
        '<PackageReference Include="Y" Version="1.0.0" /></ItemGroup></Project>')
    f = _project(tmp_path, '<Import Project="a.props" />')
    assert _refs(f, tmp_path) == {"Y": ("1.0.0", "")}


def test_an_unconditional_update_replaces_the_version(tmp_path: Path) -> None:
    (tmp_path / "Directory.Build.props").write_text(
        '<Project><ItemGroup><PackageReference Include="Z" Version="1.0.0" />'
        "</ItemGroup></Project>")
    f = _project(tmp_path, '<ItemGroup><PackageReference Update="Z" Version="2.0.0" />'
                           "</ItemGroup>")
    assert _refs(f, tmp_path)["Z"][0] == "2.0.0"
