"""#499: docs, Jest, Conan and playground folders are material, by the one rule.

Coordination 05.12.2026: doc, docs, dev-docs and website are docs material;
__tests__ (Jest) and test_package (Conan, exactly: no test_* family) test
material; playground example material. Whole names, below the project root
only, visible as jochwacht:excluded-folder. Measured before: excalidraw
4372494 dev-docs/pnpm-lock.yaml (a Docusaurus site) put 942 packages into
the bill as shipped; vite c126c33 shipped typescript 7.0.2 (through
packages/vite/src/node/__tests__) and esbuild 0.28.2 (through
playground/tailwind-v3); masl 7a59e1f masl-codegen/test_package required
five packages. Real cases: the clones of the story workflow.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest
from storykit import props


def _tree(var: str) -> Path:
    where = os.environ.get(var, "")
    if not where or not (Path(where) / ".git").exists():
        pytest.fail(f"{var} must name the clone the story workflow prepares")
    return Path(where)


def _folder(c: dict[str, Any]) -> str:
    return props(c).get("jochwacht:excluded-folder", "")


@pytest.mark.story(499)
def test_excalidraw_dev_docs_ship_nothing(bill: Any) -> None:
    comps = bill(_tree("JW_STORY_EXCALIDRAW")).components
    docs = [c for c in comps if _folder(c) == "dev-docs"]
    assert len(docs) >= 900 and all(c["scope"] == "excluded" for c in docs)
    s = {(c["name"], c.get("version", "")): c["scope"] for c in comps}
    assert s[("@docusaurus/core", "2.2.0")] == "excluded"
    assert s[("@braintree/sanitize-url", "6.0.2")] == "required"   # the product's own


@pytest.mark.story(499)
def test_vite_tests_and_playground_ship_nothing(bill: Any) -> None:
    comps = bill(_tree("JW_STORY_VITE")).components
    s = {(c["name"], c.get("version", "")): c["scope"] for c in comps}
    assert s[("typescript", "7.0.2")] == "excluded"     # packages/vite/src/node/__tests__
    assert s[("esbuild", "0.28.2")] == "excluded"       # playground/tailwind-v3
    assert s[("postcss", "8.5.34")] == "required"
    assert any(_folder(c) == "playground" for c in comps)


@pytest.mark.story(499)
def test_masl_test_package_is_test_material(bill: Any) -> None:
    comps = bill(_tree("JW_STORY_MASL") / "masl-codegen").components
    xtuml = {c["name"]: c for c in comps if c["name"].startswith("xtuml_")}
    assert set(xtuml) == {"xtuml_swa", "xtuml_asn1", "xtuml_transient", "xtuml_sqlite",
                          "xtuml_idm"}
    assert all(c["scope"] == "excluded" and _folder(c) == "test_package"
               for c in xtuml.values())


@pytest.mark.story(499)
def test_a_project_named_playground_is_its_own_product(bill: Any) -> None:
    # the scanned folder's name never counts: vite's playground scanned as
    # the project is not example material as a whole
    comps = bill(_tree("JW_STORY_VITE") / "playground").components
    assert comps and not any(_folder(c).startswith("playground") for c in comps)
