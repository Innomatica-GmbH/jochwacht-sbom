"""#368 and #369: a Go bill holds the built modules and the standard library.

kunde4 (jw-pi3, 0.21.1, 03.12.2026): without a usable toolchain every line of
go.sum became a component, the ``/go.mod``-only lines included, all
``required`` (coredns 360 instead of 209, golang.org/x/net in 11 versions);
``vendor/modules.txt`` was not read (dnscrypt-proxy 40/33); the purl carried
``%2F``; the Go standard library was missing without a word.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

import jochwacht_sbom.sbom.scanner as sc
from jochwacht_sbom.cli import main
from jochwacht_sbom.sbom.scanner import GO_TOOL_MISSING, parse_go_mod

GO_MOD = """module example.test/router

go 1.22.4

toolchain go1.22.7

require (
\tgithub.com/miekg/dns v1.1.58
\tgolang.org/x/net v0.24.0 // indirect
)

require golang.org/x/sys v0.19.0 // indirect

replace github.com/miekg/dns => github.com/example/dns v1.1.59-fork
"""

# go.sum the way go writes it: superseded versions, /go.mod-only lines
GO_SUM = "".join(
    f"golang.org/x/net {v}/go.mod h1:x=\n" for v in (
        "v0.0.0-20190404232315-eb5bcb51f2a3", "v0.0.0-20210226172049-e18ecbb05110",
        "v0.10.0", "v0.17.0", "v0.21.0", "v0.22.0")
) + (
    "golang.org/x/net v0.24.0 h1:a=\n"
    "golang.org/x/net v0.24.0/go.mod h1:b=\n"
    "github.com/miekg/dns v1.1.58 h1:c=\n"
    "github.com/miekg/dns v1.1.58/go.mod h1:d=\n"
    "golang.org/x/sys v0.19.0 h1:e=\n"
    "golang.org/x/sys v0.19.0/go.mod h1:f=\n"
    "golang.org/x/mod v0.16.0/go.mod h1:g=\n"
    "golang.org/x/tools v0.20.0/go.mod h1:h=\n"
)


def _project(tmp_path: Path, go_mod: str = GO_MOD) -> Path:
    proj = tmp_path / "router"
    proj.mkdir()
    (proj / "go.mod").write_text(go_mod, encoding="utf-8")
    (proj / "go.sum").write_text(GO_SUM, encoding="utf-8")
    (proj / "main.go").write_text("package main\n\nfunc main() {}\n", encoding="utf-8")
    return proj


def _bill(proj: Path) -> tuple[dict[str, Any], str]:
    res = CliRunner().invoke(main, [str(proj)])
    assert res.exit_code == 0, res.output
    doc: dict[str, Any] = json.loads((proj / "sbom.cdx.json").read_text(encoding="utf-8"))
    return doc, res.output


def _props(comp: dict[str, Any]) -> dict[str, str]:
    return {p["name"]: p["value"] for p in comp.get("properties", [])}


@pytest.fixture
def no_go(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sc.shutil, "which", lambda _: None)


@pytest.mark.usefixtures("no_go")
def test_without_toolchain_and_vendor_the_go_mod_requirements_stand(tmp_path: Path) -> None:
    doc, output = _bill(_project(tmp_path))
    golang = [c for c in doc["components"] if c["purl"].startswith("pkg:golang/")]
    by_name = {c["name"]: c for c in golang}
    # go.mod's selection, the replacement built; nothing that only go.sum names
    assert sorted(by_name) == ["github.com/example/dns", "golang.org/x/net",
                               "golang.org/x/sys", "stdlib"]
    assert [c["version"] for c in golang if c["name"] == "golang.org/x/net"] == ["0.24.0"]
    for name in ("github.com/example/dns", "golang.org/x/net", "golang.org/x/sys"):
        assert _props(by_name[name])["jochwacht:version-unresolved"] == sc.GO_UNRESOLVED
    assert "golang.org/x/mod" not in json.dumps(doc) and "golang.org/x/tools" not in json.dumps(doc)
    # said, and said last
    assert output.rstrip().splitlines()[-1].startswith("Go: Go toolchain missing")
    assert GO_TOOL_MISSING in " ".join(output.split())


@pytest.mark.usefixtures("no_go")
def test_the_closing_note_also_ends_a_dry_run(tmp_path: Path) -> None:
    res = CliRunner().invoke(main, [str(_project(tmp_path)), "--dry-run"])
    assert res.exit_code == 0, res.output
    assert res.stderr.rstrip().splitlines()[-1].startswith("Go: Go toolchain missing")


@pytest.mark.usefixtures("no_go")
def test_vendor_modules_txt_is_the_list(tmp_path: Path) -> None:
    proj = _project(tmp_path)
    (proj / "vendor").mkdir()
    (proj / "vendor" / "modules.txt").write_text(
        "# github.com/miekg/dns v1.1.58 => github.com/example/dns v1.1.59-fork\n"
        "## explicit; go 1.19\n"
        "github.com/miekg/dns\n"
        "# golang.org/x/net v0.24.0\n"
        "## explicit; go 1.18\n"
        "golang.org/x/net/bpf\n"
        "golang.org/x/net/ipv4\n"
        "# golang.org/x/sys v0.19.0\n"
        "## explicit; go 1.18\n"
        "# golang.org/x/mod v0.16.0\n"
        "## explicit\n"
        "# example.test/local => ./local\n",
        encoding="utf-8")
    doc, output = _bill(proj)
    golang = {(c["name"], c.get("version")) for c in doc["components"]
              if c["purl"].startswith("pkg:golang/")}
    # modules with a vendored package; x/sys and x/mod have none
    assert golang == {("github.com/example/dns", "1.1.59-fork"),
                      ("golang.org/x/net", "0.24.0"), ("stdlib", "1.22.7")}
    assert "version-unresolved" not in json.dumps(doc)
    assert "Go toolchain missing" not in output


@pytest.mark.usefixtures("no_go")
def test_a_go_purl_keeps_its_slashes(tmp_path: Path) -> None:
    doc, _ = _bill(_project(tmp_path))
    purls = {c["purl"] for c in doc["components"]}
    assert "pkg:golang/golang.org/x/net@0.24.0" in purls
    assert not any("%2F" in p for p in purls)


@pytest.mark.usefixtures("no_go")
@pytest.mark.parametrize(("lines", "version", "source"), [
    ("go 1.22.4\n\ntoolchain go1.22.7\n", "1.22.7", "go.mod: toolchain go1.22.7"),
    ("go 1.22.4\n", "1.22.4", "go.mod: go 1.22.4"),
])
def test_the_standard_library_from_go_mod(tmp_path: Path, lines: str, version: str,
                                          source: str) -> None:
    doc, _ = _bill(_project(tmp_path, "module example.test/r\n\n" + lines))
    stdlib = next(c for c in doc["components"] if c["name"] == "stdlib")
    assert (stdlib["version"], stdlib["purl"]) == (version, f"pkg:golang/stdlib@{version}")
    assert _props(stdlib)["jochwacht:go-version-source"] == source


@pytest.mark.usefixtures("no_go")
def test_a_bare_go_line_gives_the_standard_library_without_version(tmp_path: Path) -> None:
    doc, _ = _bill(_project(tmp_path, "module example.test/r\n\ngo 1.22\n"))
    stdlib = next(c for c in doc["components"] if c["name"] == "stdlib")
    assert "version" not in stdlib and stdlib["purl"] == "pkg:golang/stdlib"
    props = _props(stdlib)
    assert props["jochwacht:declared-range"] == ">=1.22"
    assert props["jochwacht:version-unresolved"] == "go.mod names only go 1.22"


@pytest.mark.usefixtures("no_go")
def test_a_go_sum_without_go_mod(tmp_path: Path) -> None:
    proj = tmp_path / "loose"
    proj.mkdir()
    (proj / "go.sum").write_text(GO_SUM, encoding="utf-8")
    doc, _ = _bill(proj)
    golang = {c["name"]: c for c in doc["components"] if c["purl"].startswith("pkg:golang/")}
    # only lines with a module hash, the highest version, optional
    assert sorted(golang) == ["github.com/miekg/dns", "golang.org/x/net", "golang.org/x/sys"]
    assert golang["golang.org/x/net"]["version"] == "0.24.0"
    assert all(c["scope"] == "optional" for c in golang.values())


def test_parse_go_mod() -> None:
    mod = parse_go_mod(GO_MOD)
    assert (mod["go"], mod["toolchain"]) == ("1.22.4", "go1.22.7")
    assert mod["require"] == {"github.com/miekg/dns": "v1.1.58", "golang.org/x/net": "v0.24.0",
                              "golang.org/x/sys": "v0.19.0"}
    assert mod["replace"] == {("github.com/miekg/dns", ""): ("github.com/example/dns",
                                                             "v1.1.59-fork")}


@pytest.mark.usefixtures("no_go")
def test_the_bill_is_valid_cyclonedx(tmp_path: Path) -> None:
    pytest.importorskip("cyclonedx.validation.json")
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator

    doc, _ = _bill(_project(tmp_path, "module example.test/r\n\ngo 1.22\n"))
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(doc)) is None


@pytest.mark.skipif(shutil.which("go") is None, reason="needs a Go toolchain")
def test_with_real_go_the_standard_library_is_never_the_toolchain(tmp_path: Path) -> None:
    """The real path: go list on a module without dependencies, offline. The
    Go of the scanning machine is no version of the project (#961: go1.22.2
    gave 82 findings on a go.mod saying "go 1.14"): "go 1.21" fixes none."""
    proj = tmp_path / "tool"
    proj.mkdir()
    (proj / "go.mod").write_text("module example.test/tool\n\ngo 1.21\n", encoding="utf-8")
    (proj / "main.go").write_text(
        'package main\n\nimport "net/http"\n\nfunc main() { _ = http.ListenAndServe }\n',
        encoding="utf-8")
    doc, output = _bill(proj)
    stdlib = next(c for c in doc["components"] if c["name"] == "stdlib")
    assert "version" not in stdlib and stdlib["purl"] == "pkg:golang/stdlib"
    assert "jochwacht:go-version-source" not in _props(stdlib)
    assert _props(stdlib)["jochwacht:declared-range"] == ">=1.21"
    assert "Go toolchain missing" not in output


@pytest.mark.usefixtures("no_go")
def test_a_relative_project_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Measured on coredns: `jochwacht-sbom coredns` (relative) found no Go
    module at all, since the reader compared a relative path with the
    resolved folder."""
    _project(tmp_path)
    monkeypatch.chdir(tmp_path)
    res = CliRunner().invoke(main, ["router"])
    assert res.exit_code == 0, res.output
    doc = json.loads((tmp_path / "router" / "sbom.cdx.json").read_text(encoding="utf-8"))
    names = {c["name"] for c in doc["components"] if c["purl"].startswith("pkg:golang/")}
    assert {"golang.org/x/net", "stdlib"} <= names


def test_with_go_only_the_built_modules_stand(tmp_path: Path,
                                              monkeypatch: pytest.MonkeyPatch) -> None:
    """Measured on coredns v1.11.3 with Go: the 120 modules of go list -deps
    and, beside them, 11 go.mod requirements that are not built as
    pkg:generic entries from the build-file reader. Only the built set stands."""
    proj = _project(tmp_path)
    monkeypatch.setattr(sc.shutil, "which", lambda _: "/usr/bin/go")

    def fake_run_go(args: list[str], cwd: Path, timeout: float = 180.0) -> tuple[bool, str]:
        if args[:2] == ["list", "-f"]:
            return True, "main\texample.test/router\n"
        if args[:3] == ["list", "-deps", "-json"]:
            return True, '{"Module": {"Path": "golang.org/x/net", "Version": "v0.24.0"}}\n'
        if args == ["env", "GOVERSION"]:
            return True, "go1.22.7\n"
        raise AssertionError(args)

    monkeypatch.setattr(sc, "_run_go", fake_run_go)
    doc, output = _bill(proj)
    assert {(c["name"], c.get("version")) for c in doc["components"]} == {
        ("golang.org/x/net", "0.24.0"), ("stdlib", "1.22.7")}
    assert "Go toolchain missing" not in output


def test_the_readme_says_what_a_go_bill_holds() -> None:
    readme = " ".join((Path(__file__).resolve().parents[1] / "README.md")
                      .read_text(encoding="utf-8").split())
    assert "Without Go, a `vendor/modules.txt` is the list." in readme
    assert "the run ends with \"Go toolchain missing\"" in readme
    assert "`pkg:golang/stdlib@<version>`" in readme
