"""story(319): the bill takes licence, checksum and the root from what the
project states.

The real case: uptime-kuma at 4226a7c (neukunde: 0 licences of 1187, no
checksum, the root named after the folder). Decision of the coordination
(04.12.2026): (a) licence, (b) npm ``integrity`` as checksum, (d) the root
from package.json, (e) the closing output names what is missing; (c) no
dependency graph — the output says so.
"""

from __future__ import annotations

import base64
import json
import shutil
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX, valid_cyclonedx

pytestmark = pytest.mark.story(319)

KUMA = FIX / "uptime_kuma_4226a7c"


def test_uptime_kuma_licence_checksum_root(tmp_path: Path, bill: Any) -> None:
    proj = tmp_path / "some-folder-name"
    shutil.copytree(KUMA, proj, ignore=shutil.ignore_patterns("SOURCE.md"))
    b = bill(proj)
    assert b.exit_code == 0, b.output
    npm = b.of("pkg:npm/")
    # the whole repository adds ts-node ^10.9.1 of extra/push-examples (1182)
    assert len(npm) == 1181
    assert sum(1 for c in npm if c.get("licenses")) == 1170
    assert sum(1 for c in npm if c.get("hashes")) == 1181
    lock = json.loads((KUMA / "package-lock.json").read_text(encoding="utf-8"))
    entry = lock["packages"]["node_modules/lodash"]
    lodash = next(c for c in npm if c["name"] == "lodash" and c["version"] == entry["version"])
    alg, b64 = entry["integrity"].split("-", 1)
    assert lodash["hashes"] == [{"alg": "SHA-512", "content": base64.b64decode(b64).hex()}]
    assert alg == "sha512"
    assert lodash["licenses"] == [{"license": {"id": entry["license"]}}]
    root = b.doc["metadata"]["component"]
    assert (root["name"], root["version"]) == ("uptime-kuma", "3.0.0-beta.4")
    assert root["licenses"] == [{"license": {"id": "MIT"}}]
    assert "dependencies" not in b.doc or not b.doc["dependencies"]
    assert ("Not in the bill: 11 of 1181 component(s) without a licence, 0 without a "
            "checksum.") in b.output
    assert ("The bill holds no dependency graph (CycloneDX dependencies): this collector "
            "does not read one.") in b.output
    valid_cyclonedx(b.doc)
