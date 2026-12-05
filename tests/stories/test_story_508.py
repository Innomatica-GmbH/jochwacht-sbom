"""#508: the configurations of a gradle.lockfile decide.

Measured 05.12.2026 (ecosystem series 2): the reader cut everything after
"=". solr 5ee9d86 locks 450 coordinates in 37 lockfiles; 106 of them stand
only in test classpaths, ratDeps (the licence checker), swaggerBuild,
errorprone, javacc or jarValidation, all were required; nine more only on
the compile classpath (compileOnly, decided as Maven's provided). Real case:
every lockfile of solr in its folder as a fixture.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

import pytest
from storykit import FIX, props

COMPILE_ONLY = "gradle compileOnly: on the compile classpath only, not shipped"


@pytest.mark.story(508)
def test_solr_ships_what_a_runtime_or_compile_classpath_holds(bill: Any) -> None:
    comps = bill(FIX / "solr_5ee9d86").components
    assert Counter(c["scope"] for c in comps) == Counter({"required": 335, "excluded": 115})
    c = {(x["name"], x["version"]): x for x in comps}
    assert props(c[("org.apache.rat/apache-rat", "0.18")])["jochwacht:not-shipped-reason"] \
        == "gradle.lockfile: only in ratDeps; not shipped"
    assert c[("junit/junit", "3.8.1")]["scope"] == "excluded"
    # solr/test-framework ships junit in its runtimeClasspath
    assert c[("junit/junit", "4.13.2")]["scope"] == "required"
    assert c[("com.fasterxml.jackson.core/jackson-databind", "2.22.3")]["scope"] == "required"
    # compileOnly (coordination 05.12.2026: as Maven's provided): nine
    # annotations on a compile classpath and on no runtime classpath
    only = [k for k, x in c.items()
            if props(x).get("jochwacht:not-shipped-reason") == COMPILE_ONLY]
    assert len(only) == 9
    assert ("com.github.spotbugs/spotbugs-annotations", "4.10.5") in only
