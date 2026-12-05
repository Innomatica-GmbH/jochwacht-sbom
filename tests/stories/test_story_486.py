"""#486: the library targets of a library in the bill are that library.

Measured 05.12.2026 (before-output on the ticket): tesla-ble 67ec5c7 fetches
mbedtls (FetchContent, branch mbedtls-3.6.6-idf) and links mbedcrypto and
mbedx509; the bill had three components, mbedcrypto and mbedx509 optional
without a version. The targets per library: sbom/data/library_targets.yaml.
Real cases: the whole tesla-ble clone (JW_STORY_TESLA) and pico-sdk 2.1.1
with lwip and mbedtls checked out (JW_STORY_PICO), both prepared by the story
workflow.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest
from storykit import props


def _tree(var: str) -> Path:
    where = os.environ.get(var, "")
    if not where or not (Path(where) / ".git").exists():
        pytest.fail(f"{var} must name the git work tree the story workflow clones")
    return Path(where)


@pytest.mark.story(486)
def test_tesla_ble_has_one_mbedtls_on_its_branch(bill: Any) -> None:
    comps = {c["name"]: c for c in bill(_tree("JW_STORY_TESLA")).components}
    assert "mbedcrypto" not in comps and "mbedx509" not in comps
    mbedtls = comps["mbedtls"]
    assert props(mbedtls)["jochwacht:declared-range"] == "branch:mbedtls-3.6.6-idf"
    assert props(mbedtls)["jochwacht:library-targets"] == "mbedcrypto, mbedx509"
    # the counter-check: a second real library stays its own component
    assert comps["nanopb"]["version"] == "0.4.9.1"


@pytest.mark.story(486)
def test_pico_sdk_has_mbedtls_once(bill: Any) -> None:
    comps = [c for c in bill(_tree("JW_STORY_PICO")).components
             if "mbed" in c["name"].lower()]
    assert [(c["name"], c["version"]) for c in comps] == [("mbedtls", "2.28.8")]
