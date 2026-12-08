"""#541: a fetch from a *.cmake module is optional with its reason; a fetch
from CMakeLists.txt stays as it was; no name decides."""

from __future__ import annotations

from pathlib import Path

import pytest

from jochwacht_sbom.sbom.cmake_fetches import CMAKE_MODULE_FETCH_REASON
from jochwacht_sbom.sbom.scanner import scan_cmake, scan_cmake_fetches

FETCH = """include(FetchContent)
FetchContent_Declare({name}
  GIT_REPOSITORY https://github.com/example/{name}.git
  GIT_TAG v1.2.3)
FetchContent_MakeAvailable({name})
"""


@pytest.mark.parametrize("name", ["googletest", "zlib", "fmt"])
def test_a_module_fetch_is_optional_whatever_its_name(tmp_path: Path, name: str) -> None:
    module = tmp_path / "Deps.cmake"
    module.write_text(FETCH.format(name=name), encoding="utf-8")
    (dep,) = scan_cmake_fetches(module)
    assert dep.name == name and dep.version == "1.2.3"
    assert dep.scope == "optional"
    assert dep.properties["not-resolved-reason"] == CMAKE_MODULE_FETCH_REASON


def test_a_fetch_in_cmakelists_stays_as_it_was(tmp_path: Path) -> None:
    lists = tmp_path / "CMakeLists.txt"
    lists.write_text("project(app C)\n" + FETCH.format(name="googletest"), encoding="utf-8")
    deps = [d for d in scan_cmake(lists) if d.name == "googletest"]
    assert deps and all("not-resolved-reason" not in d.properties for d in deps)
    assert all(d.scope != "optional" or d.condition for d in deps)
