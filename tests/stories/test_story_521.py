"""#521: OpenWrt package Makefiles are named as not read.

An OpenWrt feed (openwrt/routing ea8633d) holds one Makefile per package,
with PKG_NAME, PKG_VERSION, PKG_HASH, PKG_LICENSE. They were neither read
nor named: the run said "No external components found … no third-party
packages are declared … plausible", while Yocto layers and Buildroot
external trees are named as "no reader". A Makefile that includes
$(INCLUDE_DIR)/package.mk and calls BuildPackage or KernelPackage is now
counted as openwrt-package. Real case: ten package Makefiles of routing.

Since #525 these packages are read (declared, not resolved); story 525
holds what the bill says of them. Here: they are named, never "plausible".
"""

from __future__ import annotations

from typing import Any

import pytest
from storykit import FIX


@pytest.mark.story(521)
def test_openwrt_packages_are_named(bill: Any) -> None:
    out = " ".join(bill(FIX / "openwrt_routing_ea8633d").output.split())
    assert "10 openwrt recipe(s)/package(s) declared, not resolved" in out
    assert "plausible" not in out
