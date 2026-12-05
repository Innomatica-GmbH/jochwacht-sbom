"""#505: what the scope of a Maven dependency says."""

from __future__ import annotations

from pathlib import Path

from jochwacht_sbom.sbom.scanner import scan_pom_xml

POM = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <groupId>org.acme</groupId><artifactId>app</artifactId><version>1.0</version>
  <properties><lib.version>2.3</lib.version></properties>
  <dependencyManagement><dependencies>
    <dependency><groupId>org.pin</groupId><artifactId>pinned</artifactId><version>9</version></dependency>
    <dependency><groupId>org.bom</groupId><artifactId>bom</artifactId><version>1</version>
      <type>pom</type><scope>import</scope></dependency>
  </dependencies></dependencyManagement>
  <dependencies>
    <dependency><groupId>org.lib</groupId><artifactId>lib</artifactId><version>${lib.version}</version></dependency>
    <dependency><groupId>org.run</groupId><artifactId>run</artifactId><version>1</version><scope>runtime</scope></dependency>
    <dependency><groupId>org.t</groupId><artifactId>t</artifactId><version>${missing.version}</version><scope>test</scope></dependency>
    <dependency><groupId>org.p</groupId><artifactId>p</artifactId><version>1</version><scope>provided</scope></dependency>
    <dependency><groupId>org.s</groupId><artifactId>s</artifactId><version>1</version><scope>system</scope></dependency>
    <dependency><groupId>org.acme</groupId><artifactId>other</artifactId><version>3</version></dependency>
  </dependencies>
  <build><plugins><plugin><artifactId>p</artifactId><dependencies>
    <dependency><groupId>org.ow2.asm</groupId><artifactId>asm</artifactId><version>9</version></dependency>
  </dependencies></plugin></plugins></build>
</project>"""


def _read(where: Path) -> dict[str, tuple[str, str, str, str]]:
    return {d.name: (d.version, d.declared_range, d.scope, d.scope_reason)
            for d in scan_pom_xml(where / "pom.xml")}


def test_the_scope_decides(tmp_path: Path) -> None:
    (tmp_path / "pom.xml").write_text(POM, encoding="utf-8")
    d = _read(tmp_path)
    assert "org.pin/pinned" not in d and "org.bom/bom" not in d   # pins, not uses
    assert d["org.lib/lib"][:3] == ("2.3", "", "")                 # its property
    assert d["org.run/run"][2] == ""                               # runtime ships
    assert d["org.t/t"] == ("", "${missing.version}", "excluded",
                            "pom.xml scope test: needed for tests only, not shipped")
    assert d["org.p/p"][3] == ("pom.xml scope provided: supplied by the runtime "
                               "environment, not shipped")
    assert d["org.s/s"][3] == "pom.xml scope system: local jar, not resolved"
    assert d["org.ow2.asm/asm"][2:] == (
        "excluded", "pom.xml plugin dependency: a tool to build with, not shipped")
    # a build of one module has no own modules: the same group is another project
    assert d["org.acme/other"][0] == "3"


def test_a_module_of_its_own_build_is_no_dependency(tmp_path: Path) -> None:
    (tmp_path / "pom.xml").write_text(POM.replace("<dependencies>\n    <dependency>"
                                                  "<groupId>org.lib", "<modules><module>"
                                                  "app</module></modules><dependencies>\n"
                                                  "    <dependency><groupId>org.lib", 1),
                                      encoding="utf-8")
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "pom.xml").write_text(POM, encoding="utf-8")
    assert "org.acme/other" not in _read(tmp_path / "app")
    assert "org.acme/other" not in _read(tmp_path)


def test_the_pipeline_reader_reads_the_scope(tmp_path: Path) -> None:
    from jochwacht_sbom.analyzer.pipeline.tier2_structured import PomXmlParser

    (tmp_path / "pom.xml").write_text(POM, encoding="utf-8")
    found = {d.name: d.scope for d in
             PomXmlParser().scan("maven", tmp_path / "pom.xml", tmp_path).dependencies}
    assert "org.bom:bom" not in found                      # import: no dependency
    assert found["org.t:t"] == "test" and found["org.p:p"] == "provided"
    assert found["org.s:s"] == "system" and found["org.run:run"] == "runtime"
    assert found["org.ow2.asm:asm"] == "plugin"
