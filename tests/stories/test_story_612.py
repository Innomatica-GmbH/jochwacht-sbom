"""#612: the shared files come from the suite again, #543 stays.

#543 took the suite's knowledge-base check out of this package's copies of
``tier4_regex.py`` and ``sbom/classify.py``: the import never resolved here,
so every name a build file gives kept confidence 0.70 and no name was
filtered or excused by a knowledge base. The suite now passes that check as a
parameter and the copies are generated again (``ci/sync-twin.py``); the
collector passes none. These tests hold before and after that change.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

import pytest

CMAKE = """cmake_minimum_required(VERSION 3.16)
project(fw C)
find_package(OpenSSL REQUIRED)
find_package(ZLIB)
find_package(TotallyMadeUpLib612 REQUIRED)
add_executable(fw main.c)
"""


def _project(root: Path) -> Path:
    root.mkdir()
    (root / "CMakeLists.txt").write_text(CMAKE, encoding="utf-8")
    (root / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    return root


@pytest.mark.story(612)
def test_every_name_of_a_build_file_keeps_one_confidence(tmp_path: Path) -> None:
    from jochwacht_sbom.analyzer.pipeline import _discover_scanners
    from jochwacht_sbom.analyzer.pipeline.tier4_regex import RegexScanner

    project = _project(tmp_path / "fw")
    regex = [s for s in _discover_scanners({4}) if isinstance(s, RegexScanner)]
    assert len(regex) == 1
    result = regex[0].scan("cmake", project / "CMakeLists.txt", project)
    # a knowledge base's whitelist would drop the unknown name and lift the known ones to 0.85
    assert sorted((d.name, d.confidence) for d in result.dependencies) == [
        ("OpenSSL", 0.70), ("TotallyMadeUpLib612", 0.70), ("ZLIB", 0.70)]


@pytest.mark.story(612)
def test_the_bill_names_what_the_build_file_names(bill: Any, tmp_path: Path) -> None:
    run = bill(_project(tmp_path / "fw"))
    assert run.exit_code == 0, run.output
    assert sorted(c["name"] for c in run.components) == [
        "OpenSSL", "TotallyMadeUpLib612", "ZLIB"]


@pytest.mark.story(612)
def test_no_knowledge_base_excuses_a_parser_false_hit() -> None:
    from jochwacht_sbom.sbom.classify import classify_components, is_suspect
    from jochwacht_sbom.sbom.scanner import Dependency

    assert is_suspect("int", "", "cmake") is True
    kept, suspects = classify_components([
        Dependency(name="int", version="", ecosystem="cmake"),
        Dependency(name="OpenSSL", version="3.0.0", ecosystem="cmake")])
    assert [d.name for d in kept] == ["OpenSSL"]
    assert suspects == ["int"]


@pytest.mark.story(612)
def test_the_package_has_no_knowledge_base_and_imports_none() -> None:
    for module in ("jochwacht_sbom.sbom.knowledge_db", "jochwacht_sbom.sbom.enrich"):
        assert importlib.util.find_spec(module) is None, module
    import jochwacht_sbom

    package = Path(jochwacht_sbom.__file__).parent
    for shared in ("analyzer/pipeline/tier4_regex.py", "sbom/classify.py"):
        text = (package / shared).read_text(encoding="utf-8")
        assert "import" in text
        for line in text.splitlines():
            if line.lstrip().startswith(("import ", "from ")):
                assert "knowledge_db" not in line and "sbom.enrich" not in line, line
