"""#510: checksums without file names are said as such.

Measured 05.12.2026 (ecosystem series 2): warehouse 4d99e05 pins 271
packages with two or more --hash lines; the run said "a checksum per file
(wheels for several platforms, no sdist)". A requirements file names no
file: whether an sdist is among the checksums is not stated. Real cases:
warehouse's requirements files and pipenv's Pipfile.lock; counter-check:
poetry's poetry.lock names its files, neither sentence comes.
"""

from __future__ import annotations

from typing import Any

import pytest
from storykit import FIX

UNNAMED = ("component(s) with several checksums without file names (requirements "
           "--hash, Pipfile.lock): which one is the package's is not stated, none in "
           "the bill.")
WHEELS = "component(s) with a checksum per file (wheels for several platforms, no sdist)"


@pytest.mark.story(510)
def test_warehouse_requirements_name_no_file(bill: Any) -> None:
    out = " ".join(bill(FIX / "warehouse_4d99e05").output.split())
    assert f"271 {UNNAMED}" in out          # 276 pins, 271 with two or more hashes
    assert WHEELS not in out


@pytest.mark.story(510)
def test_pipfile_lock_names_no_file(bill: Any) -> None:
    out = " ".join(bill(FIX / "pipenv_98a1886").output.split())
    assert UNNAMED in out and WHEELS not in out


@pytest.mark.story(510)
def test_poetry_lock_names_its_files(bill: Any) -> None:
    # every package of poetry's lock has an sdist or one file: a checksum each
    out = " ".join(bill(FIX / "poetry_3cc663a").output.split())
    assert UNNAMED not in out and WHEELS not in out
