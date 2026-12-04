"""#431: the modules of the project's own Maven tree are the project itself.

dcm4che dd6f352 (measured 04.12.2026): after #301, 89 of its own modules
stood as dependencies without a version (``${project.version}``); with this
change 90 own entries are named as the project and the bill holds 33
components, 7 of them with a property the pom.xml does not set.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from click.testing import CliRunner

from jochwacht_sbom.cli import main
from jochwacht_sbom.sbom.project_identity import is_own, maven_modules

_NS = 'xmlns="http://maven.apache.org/POM/4.0.0"'


def _pom(where: Path, body: str) -> None:
    where.mkdir(parents=True, exist_ok=True)
    (where / "pom.xml").write_text(
        f"<project {_NS}><modelVersion>4.0.0</modelVersion>{body}</project>",
        encoding="utf-8")


def _dep(group: str, artifact: str, version: str) -> str:
    return (f"<dependency><groupId>{group}</groupId><artifactId>{artifact}</artifactId>"
            f"<version>{version}</version></dependency>")


def _tree(root: Path) -> Path:
    """A parent POM and two modules; module a depends on module b and on a
    library whose version the parent POM would set."""
    _pom(root, "<groupId>com.acme</groupId><artifactId>acme-parent</artifactId>"
               "<version>2.0.0</version><packaging>pom</packaging>"
               "<modules><module>a</module><module>b</module></modules>")
    parent = ("<parent><groupId>com.acme</groupId><artifactId>acme-parent</artifactId>"
              "<version>2.0.0</version></parent>")
    _pom(root / "a", parent + "<artifactId>acme-a</artifactId><dependencies>"
         + _dep("com.acme", "acme-b", "${project.version}")
         + _dep("org.ext", "ext-lib", "${ext.version}")
         + _dep("junit", "junit", "4.13.2") + "</dependencies>")
    _pom(root / "b", parent + "<artifactId>acme-b</artifactId>")
    return root


def test_the_own_modules_are_the_project_and_an_outside_one_keeps_its_reason(
        tmp_path: Path) -> None:
    root = _tree(tmp_path / "acme")
    out = tmp_path / "bill.json"
    res = CliRunner().invoke(main, [str(root), "--sbom", str(out)])
    text = " ".join(res.output.split())
    assert res.exit_code == 0, text
    comps = {c["name"]: c for c in json.loads(out.read_text(encoding="utf-8"))["components"]}
    assert "com.acme/acme-b" not in comps and "com.acme/acme-a" not in comps
    assert comps["junit/junit"]["version"] == "4.13.2"
    assert "version" not in comps["org.ext/ext-lib"]
    assert "the project itself: com.acme/acme-b" in text
    assert ("Without a version: 1 of 2 component(s); 1 with a property the pom.xml does "
            "not set (org.ext/ext-lib ${ext.version}") in text


def test_maven_modules_reads_each_pom_of_the_tree(tmp_path: Path) -> None:
    root = _tree(tmp_path / "acme")
    _pom(root / "a" / "target" / "x", "<groupId>g</groupId><artifactId>built</artifactId>")
    _pom(root / "c", "<groupId>${g}</groupId><artifactId>c</artifactId>")
    assert maven_modules(root) == {"com.acme/acme-parent", "com.acme/acme-a",
                                   "com.acme/acme-b"}
    own = {(m, "maven") for m in maven_modules(root)}
    assert is_own("com.acme:acme-b", "maven", own)       # the suite's spelling
    assert is_own("com.acme/acme-b", "maven", own)       # the collector's
    assert not is_own("com.acme/acme-b", "npm", own)
    assert not is_own("com.acme/acme", "maven", own)


def test_a_link_out_of_the_tree_is_not_followed(tmp_path: Path) -> None:
    outside = tmp_path / "other"
    _pom(outside, "<groupId>org.other</groupId><artifactId>foreign</artifactId>")
    root = _tree(tmp_path / "acme")
    try:
        os.symlink(outside, root / "linked", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("no symbolic links on this system")
    assert "org.other/foreign" not in maven_modules(root)
