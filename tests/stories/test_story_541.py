"""#541: a fetch from a *.cmake module is optional, its use not determined.

VowpalWabbit/vowpal_wabbit 00196b3 fetches googletest 1.16.0 in
cmake/VowpalWabbitUtils.cmake, inside the function that builds the test
executables; the bill had it as required. Which code calls a module's
function is not read, so the coordination decided (05.12.2026): optional,
with the reason, and no list of names decides.
"""

from __future__ import annotations

from typing import Any

import pytest
from storykit import FIX


@pytest.mark.story(541)
def test_vowpal_wabbits_googletest_is_optional_with_the_reason(bill: Any) -> None:
    run = bill(FIX / "vowpal_wabbit_cmake_00196b3")
    assert run.exit_code == 0, run.output
    (comp,) = [c for c in run.components if c["name"] == "googletest"]
    props = {p["name"]: p["value"] for p in comp["properties"]}
    assert comp.get("version") == "1.16.0"
    assert comp["scope"] == "optional"
    assert props["jochwacht:not-resolved-reason"] == (
        "fetched in a CMake module; test-only use not determined")
