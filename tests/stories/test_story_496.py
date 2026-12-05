"""#496: the project's own file: folders are no components.

Measured 05.12.2026 (ecosystem series): the regex fallback for package.json
(parsers/npm.py) had no path and kept every file: entry; it gave back the
own folders tier 2 had dropped. vite c126c33 listed 117 of its own
playground packages (@vitejs/test-added-in-entries …) as optional
components without a version. Over 350 real package.json the fallback added
nothing else; it is removed (suite PR #501, synced). Real case: the vite
clone of the story workflow (JW_STORY_VITE).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest
from storykit import props


@pytest.mark.story(496)
def test_vite_lists_none_of_its_own_folders(bill: Any) -> None:
    where = os.environ.get("JW_STORY_VITE", "")
    if not where or not (Path(where) / "pnpm-lock.yaml").is_file():
        pytest.fail("JW_STORY_VITE must name the vite clone of the story workflow")
    root = Path(where)
    # every name a package.json of vite points at an own folder with file:
    own: set[str] = set()
    for manifest in root.rglob("package.json"):
        if "node_modules" in manifest.parts:
            continue
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            continue
        for section in ("dependencies", "devDependencies", "optionalDependencies",
                        "peerDependencies"):
            for name, spec in (data.get(section) or {}).items():
                if (isinstance(spec, str) and spec.startswith("file:")
                        and (manifest.parent / spec[5:]).is_dir()):
                    own.add(name)
    assert len(own) >= 100
    comps = bill(root).components
    assert not own & {c["name"] for c in comps}
    assert not [c["name"] for c in comps
                if props(c).get("jochwacht:detected-by") == "regex-npm"]
    # what the project really depends on is still there
    assert {"postcss", "esbuild"} <= {c["name"] for c in comps}
