"""#527: a PlatformIO registry library named with and without its owner.

Marlin f4b698a names `Servo` for its LPC176x boards and
`arduino-libraries/Servo` for RP2040. They are not the same: the LPC
framework (p3p/pio-framework-arduino-lpc176x ab41696b64) brings its own
Servo 1.0.0, and PlatformIO takes a framework's library of that name
before the registry (piolib.py install_dependencies, _is_builtin).
Decided by the coordination 05.12.2026: a bare name is never mapped by
name alone; owner/name only where the project's install state says so
(.pio/libdeps/<env>/<lib>/.piopm), per board; else both stay, with the
reason; owner/library/name is owner/name.
"""

from __future__ import annotations

from typing import Any

import pytest
from storykit import FIX, props


def _servos(components: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {c["purl"]: c for c in components if c["name"] == "Servo"}


def _boards(comp: dict[str, Any]) -> list[str]:
    return [p["value"] for p in comp["properties"] if p["name"] == "jochwacht:condition"]


@pytest.mark.story(527)
def test_marlin_servo_stays_twice_with_the_reason(bill: Any) -> None:
    servos = _servos(bill(FIX / "marlin_f4b698a").components)
    assert sorted(servos) == ["pkg:generic/Servo", "pkg:generic/arduino-libraries/Servo"]
    bare = servos["pkg:generic/Servo"]
    assert _boards(bare) == ["env:LPC1768", "env:LPC1769"]
    assert props(bare)["jochwacht:not-resolved-reason"].endswith(
        "; may be arduino-libraries/Servo")
    assert "jochwacht:not-resolved-reason" not in props(
        servos["pkg:generic/arduino-libraries/Servo"])


@pytest.mark.story(527)
def test_the_install_state_names_the_owner(bill: Any) -> None:
    # .piopm files PlatformIO 6.2.0 wrote itself; env:framework has none
    servos = _servos(bill(FIX / "pio_install_state_servo").components)
    owned = servos["pkg:generic/arduino-libraries/Servo"]
    assert _boards(owned) == ["env:bare", "env:owned"]
    assert props(owned)["jochwacht:registry-owner-from"] == ".pio/libdeps (.piopm)"
    assert _boards(servos["pkg:generic/Servo"]) == ["env:framework"]
