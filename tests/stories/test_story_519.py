"""#519: a PlatformIO archive URL is its repository at a ref, not its file.

lib_deps of the form https://github.com/<owner>/<repo>/archive/refs/tags/
2.0.6.zip were named after the file ("2.0.6.zip", pkg:generic, no
version); libraries of the same file name had the same purl and were
merged: meshtastic 093b8fd, 114 archive URLs (not commented out) of 110
repositories gave 108 names; five libraries were missing from the bill
without a word (2.0.6.zip three times, 2.1.6.zip three times, 1.0.1.zip
twice). Real case: every
*.ini of meshtastic as a fixture.
"""

from __future__ import annotations

from typing import Any

import pytest
from storykit import FIX

#: the libraries that were merged into another of the same file name
MERGED = {
    "Adafruit_BME680": "pkg:github/adafruit/Adafruit_BME680@2.0.6",
    "Adafruit_LPS2X": "pkg:github/adafruit/Adafruit_LPS2X@2.0.6",
    "Adafruit_AHTX0": "pkg:github/adafruit/Adafruit_AHTX0@2.0.6",
    "Adafruit_VEML7700": "pkg:github/adafruit/Adafruit_VEML7700@2.1.6",
    "Adafruit-MLX90614-Library": "pkg:github/adafruit/Adafruit-MLX90614-Library@2.1.6",
    "AW35615": "pkg:github/mverch67/AW35615@1.0.1",
    "ErriezCRC32": "pkg:github/Erriez/ErriezCRC32@1.0.1",
    "Adafruit_BMP3XX": "pkg:github/adafruit/Adafruit_BMP3XX@2.1.6",
}


@pytest.mark.story(519)
def test_meshtastic_archives_are_their_repositories(bill: Any) -> None:
    comps = bill(FIX / "meshtastic_093b8fd").components
    by_name = {c["name"]: c for c in comps}
    for name, purl in MERGED.items():
        assert by_name[name]["purl"] == purl, name
    assert not [c["name"] for c in comps if c["name"].endswith((".zip", ".tar.gz"))]
    sha = "fa352d668c53f290cfa480a5f79ad422cd828c70"
    assert by_name["OneButton"]["version"] == sha


@pytest.mark.story(519)
def test_a_fork_an_archive_and_the_registry_are_two(bill: Any) -> None:
    sha = "343024632ee78d6216907b2353fc943a62422d80"
    mesh = {c["purl"] for c in bill(FIX / "meshtastic_093b8fd").components}
    assert {f"pkg:github/meshtastic/ESP8266Audio@{sha}",
            f"pkg:github/earlephilhower/ESP8266Audio@{sha}"} <= mesh
    assert {"pkg:github/lovyan03/LovyanGFX@1.2.35",
            "pkg:generic/lovyan03/LovyanGFX@1.2.35"} <= mesh
    marlin = {c["purl"] for c in bill(FIX / "marlin_f4b698a").components}
    assert {"pkg:github/pkElectronics/SoftwareSerialM",
            "pkg:generic/SoftwareSerialM"} <= marlin
