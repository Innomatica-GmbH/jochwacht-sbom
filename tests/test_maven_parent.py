"""#509: the local parent chain of a pom."""

from __future__ import annotations

from pathlib import Path

from jochwacht_sbom.sbom.scanner import scan_pom_xml

PARENT = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <groupId>org.acme</groupId><artifactId>{aid}</artifactId><version>2.0</version>
  <properties><lib.version>1.1</lib.version><shared.version>5</shared.version></properties>
  <dependencyManagement><dependencies>
    <dependency><groupId>org.m</groupId><artifactId>m</artifactId><version>${{shared.version}}</version></dependency>
  </dependencies></dependencyManagement>
</project>"""

CHILD = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <parent><groupId>org.acme</groupId><artifactId>parent</artifactId><version>2.0</version>{rel}</parent>
  <artifactId>child</artifactId>
  <properties><lib.version>1.2</lib.version></properties>
  <dependencies>
    <dependency><groupId>org.lib</groupId><artifactId>lib</artifactId><version>${{lib.version}}</version></dependency>
    <dependency><groupId>org.m</groupId><artifactId>m</artifactId></dependency>
  </dependencies>
</project>"""


def _versions(pom: Path) -> dict[str, str]:
    return {d.name: d.version for d in scan_pom_xml(pom)}


def test_the_child_wins_the_parent_fills_in(tmp_path: Path) -> None:
    (tmp_path / "pom.xml").write_text(PARENT.format(aid="parent"), encoding="utf-8")
    (tmp_path / "child").mkdir()
    (tmp_path / "child" / "pom.xml").write_text(CHILD.format(rel=""), encoding="utf-8")
    assert _versions(tmp_path / "child" / "pom.xml") == {"org.lib/lib": "1.2", "org.m/m": "5"}


def test_relative_path_is_followed(tmp_path: Path) -> None:
    (tmp_path / "build").mkdir()
    (tmp_path / "build" / "pom.xml").write_text(PARENT.format(aid="parent"), encoding="utf-8")
    (tmp_path / "child").mkdir()
    (tmp_path / "child" / "pom.xml").write_text(
        CHILD.format(rel="<relativePath>../build</relativePath>"), encoding="utf-8")
    assert _versions(tmp_path / "child" / "pom.xml")["org.m/m"] == "5"


def test_another_pom_above_is_no_parent(tmp_path: Path) -> None:
    (tmp_path / "pom.xml").write_text(PARENT.format(aid="something-else"), encoding="utf-8")
    (tmp_path / "child").mkdir()
    (tmp_path / "child" / "pom.xml").write_text(CHILD.format(rel=""), encoding="utf-8")
    assert _versions(tmp_path / "child" / "pom.xml") == {"org.lib/lib": "1.2", "org.m/m": ""}


def test_nothing_above_the_scanned_folder_is_read(tmp_path: Path) -> None:
    (tmp_path / "pom.xml").write_text(PARENT.format(aid="parent"), encoding="utf-8")
    (tmp_path / "child").mkdir()
    (tmp_path / "child" / "pom.xml").write_text(CHILD.format(rel=""), encoding="utf-8")
    deps = {d.name: d for d in scan_pom_xml(tmp_path / "child" / "pom.xml",
                                            root=tmp_path / "child")}
    assert deps["org.m/m"].version == ""
    assert deps["org.m/m"].properties["not-resolved-reason"] == \
        "org.acme:parent:2.0 (parent pom outside the scanned folder)"
    assert deps["org.lib/lib"].version == "1.2"           # its own property
