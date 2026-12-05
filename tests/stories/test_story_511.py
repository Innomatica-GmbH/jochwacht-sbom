"""#511: a constraints file installs nothing.

Measured 05.12.2026 (ecosystem series 2): superset f2f9f6b's
superset-frontend/plugins/plugin-chart-country-map/scripts/
requirements-constraints.txt (110 pins for a notebook) was read as an
install list: its packages stood in the bill as the product's. pip
reads such a file only with -c: it pins versions, it installs nothing.
Real case: the file in its folder as a fixture.
"""

from __future__ import annotations

from typing import Any

import pytest
from storykit import FIX

SUPERSET = FIX / "superset_f2f9f6b"


@pytest.mark.story(511)
def test_superset_constraints_file_is_named_not_read(bill: Any) -> None:
    b = bill(SUPERSET)
    assert not [c for c in b.components if c.get("purl", "").startswith("pkg:pypi/")]
    out = " ".join(b.output.split())
    assert ("superset-frontend/plugins/plugin-chart-country-map/scripts/"
            "requirements-constraints.txt (constraints file, not read)") in out
