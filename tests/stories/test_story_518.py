"""#518: PlatformIO's extra_configs are read.

platformio.ini can add files with [platformio] extra_configs (globs); they
are the same INI format, no script. Marlin f4b698a keeps all 13 lib_deps
lines in ini/*.ini; unread, the run said "No external components found …
no third-party packages are declared … plausible" and wrote no bill.
meshtastic 093b8fd keeps seven lines only in variants/*/*.ini. Marlin's
[features] and custom_marlin.* (libraries a pre: script picks per
configuration) are named in the run, not read. Real cases: Marlin's
platformio.ini with its extra_configs, every *.ini of meshtastic.
"""

from __future__ import annotations

from typing import Any

import pytest
from storykit import FIX, props


@pytest.mark.story(518)
def test_marlin_lib_deps_in_its_extra_configs(bill: Any) -> None:
    b = bill(FIX / "marlin_f4b698a")
    purls = {c["purl"] for c in b.components}
    assert "pkg:generic/markyue/Panda_SoftMasterI2C@1.0.3" in purls      # ini/stm32f1.ini
    assert "pkg:github/MarlinFirmware/MarlinSimUI@v26.11.21" in purls     # ini/native.ini
    assert "pkg:generic/USBComposite%20for%20STM32F1@1.0.9" in purls      # stm32f1-maple
    # 13 lines, 13 components (#519: Servo and arduino-libraries/Servo,
    # SoftwareSerialM and pkElectronics' fork are two each)
    libs = [c for c in b.components if "jochwacht:platform" not in props(c)
            and not c["name"].startswith(("framework-", "toolchain-", "tool-"))]
    assert len(libs) == 13          # #522: the platforms and their packages besides
    out = " ".join(b.output.split())
    assert "no third-party packages are declared" not in out
    assert ("ini/features.ini (15 entries ([features], custom_*) name libraries a build "
            "script picks per configuration, not read)") in out
    assert "ini/samd51.ini (1 entry" in out


@pytest.mark.story(518)
def test_meshtastic_lines_only_in_variant_files(bill: Any) -> None:
    names = {c["name"] for c in bill(FIX / "meshtastic_093b8fd").components}
    # variants/native/portduino.ini, variants/esp32/esp32-common.ini
    for name in ("libch341-spi-userspace", "esp32_https_server", "libpax"):
        assert name in names, name
