"""story(318): Node — shipped packages stand with the right role and the
real name.

The real case: uptime-kuma at 4226a7c (neukunde, 03.12.2026, 0.21.1: nine
shipped packages ``excluded``, ``@azure/identity@1.0.0`` instead of
``useless-module``, ``string-width-cjs`` as purl).
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX, props, scope

pytestmark = pytest.mark.story(318)

KUMA = FIX / "uptime_kuma_4226a7c"

#: The ticket's list: no ``dev`` in the lockfile, a dev copy of the same
#: version elsewhere.
SHIPPED = [("balanced-match", "1.0.2"), ("brace-expansion", "1.1.22"),
           ("minimatch", "3.1.5"), ("buffer", "6.0.3"), ("readable-stream", "2.3.8"),
           ("readable-stream", "4.8.0"), ("string_decoder", "1.1.1"),
           ("string_decoder", "1.3.0"), ("isarray", "1.0.0")]


@pytest.fixture
def kuma(tmp_path: Path, bill: Any) -> Any:
    proj = tmp_path / "uptime-kuma"
    shutil.copytree(KUMA, proj, ignore=shutil.ignore_patterns("SOURCE.md"))
    b = bill(proj)
    assert b.exit_code == 0, b.output
    return b


def test_a_shipped_copy_stays_shipped_beside_a_dev_copy(kuma: Any) -> None:
    npm = kuma.of("pkg:npm/")
    for name, version in SHIPPED:
        hits = [c for c in npm if c["name"] == name and c.get("version") == version]
        assert hits and all(scope(c) == "required" for c in hits), (name, version)
    assert ("10 component(s) ship in one place and are dev or test material in another: "
            "listed as shipped.") in kuma.output


def test_an_override_names_the_real_package(kuma: Any) -> None:
    purls = {c["purl"] for c in kuma.of("pkg:npm/")}
    assert "pkg:npm/useless-module@1.0.0" in purls
    for replaced in ("@azure/identity", "@azure/keyvault-keys", "@aws-sdk/credential-providers"):
        assert not any(c["name"] == replaced for c in kuma.components), replaced
    useless = next(c for c in kuma.components if c["name"] == "useless-module")
    assert "@azure/identity" in props(useless)["jochwacht:npm-alias"]


def test_an_alias_has_the_purl_of_the_real_package(kuma: Any) -> None:
    purls = {c["purl"] for c in kuma.of("pkg:npm/")}
    for alias, real in (("string-width-cjs", "string-width@4.2.3"),
                        ("strip-ansi-cjs", "strip-ansi@6.0.1"),
                        ("wrap-ansi-cjs", "wrap-ansi@7.0.0")):
        assert f"pkg:npm/{real}" in purls
        assert not any(alias in p for p in purls), alias


def test_the_output_counts_the_cases(kuma: Any) -> None:
    assert ("6 npm lockfile entr(y/ies) under another name (alias or override) listed under "
            "the real package name; the alias is the property jochwacht:npm-alias."
            ) in kuma.output
