"""#471: a git submodule is a component with the commit the project pins.

Measured 05.12.2026: pico-sdk 2.1.1 pins lib/lwip to 0a0452b (the tag
STABLE-2_2_0_RELEASE, lwIP 2.2.0) and lib/mbedtls to 5a764e5 (v2.28.8);
paho.mqtt.cpp 561db58 pins externals/paho.mqtt.c to 4a939dd (v1.3.16).
.gitmodules was not read; a checked-out mbedTLS put 26 pypi packages of its
own documentation into pico-sdk's bill.

Real git work trees, as a customer has them: the story workflow clones both
(JW_STORY_PICO, JW_STORY_PAHO_CPP). The version is the tag on the pinned
commit when the submodule's own git has it, else the commit: the run asks no
remote.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest
from storykit import props

LWIP = "0a0452b2c39bdd91e252aef045c115f88f6ca773"
MBEDTLS = "5a764e5555c64337ed17444410269ff21cb617b1"
PAHO_C = "4a939ddb01eea581a32fd6f0adcfee51b91d2601"


def _tree(var: str) -> Path:
    where = os.environ.get(var, "")
    if not where or not (Path(where) / ".git").exists():
        pytest.fail(f"{var} must name the git work tree the story workflow clones")
    return Path(where)


@pytest.mark.story(471)
def test_pico_sdk_lwip_and_mbedtls_with_the_version_of_their_tag(bill: Any) -> None:
    b = bill(_tree("JW_STORY_PICO"))
    subs = {c["name"]: c for c in b.components
            if "jochwacht:git-submodule-path" in props(c)}
    assert sorted(subs) == ["btstack", "cyw43-driver", "lwip", "mbedtls", "tinyusb"]
    lwip, tls = subs["lwip"], subs["mbedtls"]
    assert (lwip["version"], lwip["purl"]) == (
        "2.2.0", "pkg:github/lwip-tcpip/lwip@STABLE-2_2_0_RELEASE")
    assert props(lwip)["jochwacht:git-commit"] == LWIP
    assert props(lwip)["jochwacht:git-tag"] == "STABLE-2_2_0_RELEASE"
    assert (tls["version"], tls["purl"]) == ("2.28.8", "pkg:github/Mbed-TLS/mbedtls@v2.28.8")
    assert props(tls)["jochwacht:git-commit"] == MBEDTLS
    # not checked out: the pinned commit is the version, and it says so
    tiny = subs["tinyusb"]
    assert tiny["version"] == props(tiny)["jochwacht:git-commit"]
    assert tiny["purl"] == f"pkg:github/hathach/tinyusb@{tiny['version']}"
    assert props(tiny)["jochwacht:version-source"] == \
        "the pinned commit; no tag on it is known here"


@pytest.mark.story(471)
def test_a_checked_out_submodule_brings_none_of_its_own_build_files(bill: Any) -> None:
    b = bill(_tree("JW_STORY_PICO"))
    assert not b.of("pkg:pypi/")  # mbedTLS's documentation requirements
    assert not {"mbedcrypto", "mbedx509"} & {c["name"] for c in b.components}
    assert "msbuild-cpp" not in b.output  # mbedTLS's Visual Studio files
    assert "submodule lib/" not in b.output  # read, not named as missing


@pytest.mark.story(471)
def test_paho_mqtt_cpp_pins_paho_mqtt_c(bill: Any) -> None:
    b = bill(_tree("JW_STORY_PAHO_CPP"))
    paho = next(c for c in b.components if c["name"] == "paho.mqtt.c")
    assert paho["version"] == PAHO_C
    assert paho["purl"] == f"pkg:github/eclipse/paho.mqtt.c@{PAHO_C}"
    assert props(paho)["jochwacht:git-submodule-path"] == "externals/paho.mqtt.c"
    assert "submodule externals" not in b.output
