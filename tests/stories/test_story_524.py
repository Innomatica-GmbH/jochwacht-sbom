"""#524: ESP-IDF's component_hash is its own property, no checksum.

dependencies.lock states per registry component a component_hash, the
component manager's SHA-256 over the component's files, not a checksum of
a file. It was not in the bill at all (vibepulse ea99623: 31 of 32).
Decided: its own property jochwacht:idf-component-hash, never a CycloneDX
hash. As go.sum's h1: (#417) the components count as without a checksum,
and the run says why. Real case: vibepulse's lock.
"""

from __future__ import annotations

from typing import Any

import pytest
from storykit import FIX, props


@pytest.mark.story(524)
def test_vibepulse_component_hashes(bill: Any) -> None:
    b = bill(FIX / "vibepulse_ea99623")
    hashed = {c["name"]: c for c in b.components
              if "jochwacht:idf-component-hash" in props(c)}
    assert len(hashed) == 31                                   # all but idf
    assert props(hashed["button"])["jochwacht:idf-component-hash"] == \
        "a1f34e8ed2e61ffef1a230fd9477005c2db335c7e1f6a239f43e5f119dcbe1b0"
    assert not [c for c in hashed.values() if c.get("hashes")]
    out = " ".join(b.output.split())
    assert "it stands as the property jochwacht:idf-component-hash" in out
