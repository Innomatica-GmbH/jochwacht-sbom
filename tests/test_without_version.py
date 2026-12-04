"""#301: the bill holds real versions only, and the run says which
components carry none and why.

kunde3 (03.12.2026, dcm4che): ``${project.version}`` stood as the version
and in the purl, the parent POM not being part of the module. kunde3
(oref0) and neukunde (uptime-kuma): a package.json range without lockfile.
kunde2: ``requests==`` became a component without a word. The dcm4che
fixture holds two real module POMs (SOURCE.md).
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from click.testing import CliRunner

from jochwacht_sbom.cli import main
from jochwacht_sbom.collector import _drop_placeholder, is_placeholder
from jochwacht_sbom.sbom.scanner import pip_accepts

DCM4CHE = Path(__file__).resolve().parent / "fixtures" / "dcm4che_dd6f352"


def _run(root: Path) -> tuple[dict[str, dict[str, Any]], str, int]:
    out = root.parent / "bill.json"
    res = CliRunner().invoke(main, [str(root), "--sbom", str(out)])
    comps = json.loads(out.read_text(encoding="utf-8"))["components"] if out.exists() else []
    return {c["name"]: c for c in comps}, " ".join(res.output.split()), res.exit_code


def _declared(comp: dict[str, Any]) -> str:
    return next((p["value"] for p in comp.get("properties", [])
                 if p["name"].endswith("declared-range")), "")


def test_an_unresolved_maven_property_is_no_version(tmp_path: Path) -> None:
    root = tmp_path / "dcm4che"
    shutil.copytree(DCM4CHE, root, ignore=shutil.ignore_patterns("SOURCE.md"))
    comps, out, code = _run(root)
    assert code == 0, out
    for name, prop in (("org.dcm4che/dcm4che-dict", "${project.version}"),
                       ("commons-cli/commons-cli", "${commons-cli.version}")):
        assert "version" not in comps[name]
        assert comps[name]["purl"] == f"pkg:maven/{name}"
        assert _declared(comps[name]) == prop
    assert not any("$" in json.dumps(c.get("version", "")) or "$" in c["purl"]
                   for c in comps.values())
    # dcm4che-core is a module of this tree: the project itself (#431)
    assert "the project itself: org.dcm4che/dcm4che-core" in out
    assert "Without a version: 6 of 6 component(s); 4 with a property the pom.xml does " \
           "not set" in out
    assert "a parent POM is not read" in out
    # coordination 05.12.2026: dcm4che-core's slf4j-api and junit carry no
    # <version>; dcm4che-parent's dependencyManagement sets it
    assert ("; 2 without a version in the pom.xml (org.slf4j/slf4j-api): the version comes "
            "from a parent POM's dependencyManagement or an imported BOM, which this "
            "collector does not resolve.") in out


def test_a_managed_version_is_named_only_for_a_pom_without_one(tmp_path: Path) -> None:
    root = tmp_path / "m"
    root.mkdir()
    (root / "pom.xml").write_text(
        '<project xmlns="http://maven.apache.org/POM/4.0.0"><groupId>x</groupId>'
        '<artifactId>app</artifactId><version>1</version><dependencies>'
        '<dependency><groupId>junit</groupId><artifactId>junit</artifactId>'
        '<version>4.13.2</version></dependency></dependencies></project>',
        encoding="utf-8")
    _, out, code = _run(root)
    assert code == 0, out
    assert "Without a version" not in out and "dependencyManagement" not in out


def test_a_package_json_range_without_lockfile_says_only_a_lockfile_is_exact(
        tmp_path: Path) -> None:
    root = tmp_path / "oref"
    root.mkdir()
    (root / "package.json").write_text(
        '{"name": "x", "version": "1.0.0", "dependencies": '
        '{"lodash": "^4.17.15", "ms": "2.1.3"}}', encoding="utf-8")
    comps, out, _ = _run(root)
    assert "version" not in comps["lodash"] and comps["lodash"]["purl"] == "pkg:npm/lodash"
    assert comps["ms"]["version"] == "2.1.3"
    assert ("Without a version: 1 of 2 component(s); 1 declared only as a range "
            "(lodash ^4.17.15), not as the version installed; for npm (1) only a lockfile "
            "(package-lock.json, yarn.lock, pnpm-lock.yaml) gives exact versions.") in out


def test_requests_without_its_version_is_said_as_an_incomplete_line(tmp_path: Path) -> None:
    root = tmp_path / "app"
    root.mkdir()
    (root / "requirements.txt").write_text("requests==\nflask==3.0.0\nclick>=8\n",
                                           encoding="utf-8")
    comps, out, _ = _run(root)
    assert "version" not in comps["requests"] and _declared(comps["requests"]) == ""
    assert ("Incomplete: pip refuses 1 requirement line(s), listed without a version: "
            "requirements.txt: requests==") in out
    assert "click>=8" not in out.split("Incomplete:")[1]


def test_a_complete_bill_says_nothing_of_versions(tmp_path: Path) -> None:
    root = tmp_path / "app"
    root.mkdir()
    (root / "requirements.txt").write_text("flask==3.0.0\n", encoding="utf-8")
    _, out, _ = _run(root)
    assert "Without a version" not in out and "Incomplete" not in out


def test_pip_refuses_what_pip_refuses() -> None:
    assert not pip_accepts("requests==") and not pip_accepts("flask>=")
    for good in ("requests==2.31.0", "click>=8,<9", "x[extra]~=1.2", "pkg @ https://e.x/p.whl"):
        assert pip_accepts(good), good


def test_the_placeholder_leaves_version_and_purl_but_keeps_the_qualifiers() -> None:
    dep = SimpleNamespace(version="${project.version}", declared_range="",
                          purl="pkg:maven/g/a@${project.version}?type=jar")
    _drop_placeholder(dep)
    assert (dep.version, dep.declared_range, dep.purl) == (
        "", "${project.version}", "pkg:maven/g/a?type=jar")
    assert is_placeholder("$version") and not is_placeholder("1.2.3")
