"""#537: a run that read build files always writes the bill.

crankyoldgit/IRremoteESP8266 1e2f0f3: four boards, each platform for some
of them only (#523, #532), so nothing is built for all. The run ended with
"No components in the DEFAULT build … OpenSSL or LibreSSL … cmake
-DWITH_SSL=ON", wrote no bill and exited 0. Decided by the coordination
05.12.2026: always a bill, "Found 0 components +n conditional (…)", the
CMake text only for CMake options. tests/test_always_a_bill.py runs every
branch that ended without a file.
"""

from __future__ import annotations

from typing import Any

import pytest
from storykit import FIX


@pytest.mark.story(537)
def test_irremoteesp8266_gets_its_bill(bill: Any) -> None:
    run = bill(FIX / "irremoteesp8266_1e2f0f3")
    assert run.exit_code == 0
    out = " ".join(run.output.split())
    assert "Found 0 components +3 conditional (platformio) in 1 build files." in out
    assert "OpenSSL" not in out and "DEFAULT build" not in out
    boards = {c["name"]: sorted(p["value"] for p in c["properties"]
                                if p["name"] == "jochwacht:condition")
              for c in run.components}
    assert boards == {"espressif8266": ["env:d1_mini", "env:nodemcuv2"],
                      "espressif32": ["env:esp32dev"],
                      "platform-espressif32": ["env:esp32devIDF5x"]}
