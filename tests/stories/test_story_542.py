"""#542: PlatformIO without a build environment is never "plausible".

1technophile/OpenMQTTGateway 68b4d60, the root platformio.ini alone (its
extra_configs environments.ini, which holds every [env:…], left out). The
run said "no third-party packages are declared … plausible". Decided by the
coordination 05.12.2026: an extra_configs pattern without a match is named;
without boards everything declared is excluded with #532's reason.
"""

from __future__ import annotations

from typing import Any

import pytest
from storykit import FIX


@pytest.mark.story(542)
def test_a_root_ini_alone_names_what_is_missing(bill: Any) -> None:
    run = bill(FIX / "openmqttgateway_root_only_68b4d60")
    out = " ".join(run.output.split())
    assert run.exit_code == 0, out
    assert "plausible" not in out
    assert "extra_configs environments.ini: no file found, not read; no build environment" in out
    assert sorted(c["name"] for c in run.components) == [
        "Arduino-Log", "ArduinoJson", "Ethernet", "PicoMQTT", "WiFiManager"]
    for comp in run.components:
        props = {p["name"]: p["value"] for p in comp["properties"]}
        assert comp["scope"] == "excluded"
        assert props["jochwacht:not-shipped-reason"] == "platformio: used by no build environment"
