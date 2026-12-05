"""#476: copied libraries are in the bill with the version their own files
state, and a checked-out submodule takes its version from its files.

Measured 05.12.2026: LiteOS_Lab f261f6b copies cJSON (cJSON.h:82-84 1.7.8),
mbedTLS (version.h:51 2.16.2), lwIP (init.h:53-61 2.0.3) and
paho.mqtt.embedded-c (library.properties:2 1.0.0); none was in the bill. The
list of libraries and where each states its version:
src/jochwacht_sbom/sbom/data/copied_libraries.yaml.
Real cases: the LiteOS fixture; the sqlite amalgamation 3.46.1 of sqlite.org
(JW_STORY_SQLITE, downloaded by the story workflow with a fixed checksum);
paho.mqtt.cpp 561db58 with externals/paho.mqtt.c 4a939dd checked out
(JW_STORY_PAHO_CPP_SUB) and, as the counter-check, not checked out
(JW_STORY_PAHO_CPP, #471).
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX, props

NOTE = "version as the file states it; may differ from the release"
PAHO_C = "4a939ddb01eea581a32fd6f0adcfee51b91d2601"


def _env(var: str, inside: str) -> Path:
    where = os.environ.get(var, "")
    if not where or not (Path(where) / inside).exists():
        pytest.fail(f"{var} must name the tree the story workflow prepares")
    return Path(where)


@pytest.mark.story(476)
def test_the_four_copies_of_liteos_lab_with_their_versions(tmp_path: Path,
                                                          bill: Any) -> None:
    proj = tmp_path / "LiteOS_Lab"
    shutil.copytree(FIX / "liteos_lab_f261f6b", proj, ignore=shutil.ignore_patterns("SOURCE.md"))
    b = bill(proj)
    got = {c["name"]: (c.get("version"), c["purl"], props(c)["jochwacht:version-source"])
           for c in b.components}
    assert got == {
        "cJSON": ("1.7.8", "pkg:generic/cjson@1.7.8", "from header cJSON/cJSON.h:82-84"),
        "mbedTLS": ("2.16.2", "pkg:generic/mbedtls@2.16.2",
                    "from header network/dtls/mbedtls/mbedtls-2.16.2/include/mbedtls/"
                    "version.h:51"),
        "lwIP": ("2.0.3", "pkg:generic/lwip@2.0.3",
                 "from header network/tcpip/lwip_socket/lwip-2.0.3/src/include/lwip/"
                 "init.h:53-61"),
        "paho.mqtt.embedded-c": ("1.0.0", "pkg:generic/paho.mqtt.embedded-c@1.0.0",
                                 "from file network/mqtt/paho_mqtt/paho/"
                                 "library.properties:2"),
    }
    assert all(props(c)["jochwacht:version-note"] == NOTE for c in b.components)
    assert f"Copied libraries (4), {NOTE}: cJSON 1.7.8 (from header cJSON/cJSON.h:82-84)" \
        in b.output


@pytest.mark.story(476)
def test_the_sqlite_amalgamation_in_vendor(tmp_path: Path, bill: Any) -> None:
    amalgamation = _env("JW_STORY_SQLITE", "sqlite3.c")
    proj = tmp_path / "fw"
    (proj / "vendor" / "sqlite").mkdir(parents=True)
    for name in ("sqlite3.c", "sqlite3.h"):
        shutil.copy(amalgamation / name, proj / "vendor" / "sqlite")
    b = bill(proj)
    [sqlite] = b.components
    assert (sqlite["name"], sqlite["version"], sqlite["purl"]) == \
        ("sqlite", "3.46.1", "pkg:generic/sqlite@3.46.1")
    assert props(sqlite)["jochwacht:version-source"] == "from header vendor/sqlite/sqlite3.h:149"
    # vendor/ is searched for the listed copies only; its build files stay unread
    assert "vendor vendor/ (only the known copied libraries are read)" in b.last_line


@pytest.mark.story(476)
def test_a_copy_without_its_version_file_says_so(tmp_path: Path, bill: Any) -> None:
    proj = tmp_path / "fw"
    (proj / "third_party" / "sqlite").mkdir(parents=True)
    shutil.copy(_env("JW_STORY_SQLITE", "sqlite3.c") / "sqlite3.c", proj / "third_party" / "sqlite")
    b = bill(proj)
    [sqlite] = b.components
    assert "version" not in sqlite
    assert props(sqlite)["jochwacht:version-source"] == "no version in the copied files"
    assert ("sqlite in third_party/sqlite without a version (no version in the copied "
            "files)") in b.output


@pytest.mark.story(476)
def test_a_checked_out_submodule_states_its_version(bill: Any) -> None:
    b = bill(_env("JW_STORY_PAHO_CPP_SUB", "externals/paho.mqtt.c/version.major"))
    paho = next(c for c in b.components if c["name"] == "paho.mqtt.c")
    assert paho["version"] == "1.3.16"
    assert props(paho)["jochwacht:git-commit"] == PAHO_C
    assert props(paho)["jochwacht:version-source"] == (
        "from file externals/paho.mqtt.c/version.major:1, externals/paho.mqtt.c/"
        "version.minor:1, externals/paho.mqtt.c/version.patch:1")
    assert f"Submodules (1), {NOTE}: paho.mqtt.c 1.3.16" in b.output


@pytest.mark.story(476)
def test_not_checked_out_it_stays_the_commit(bill: Any) -> None:
    b = bill(_env("JW_STORY_PAHO_CPP", ".git"))
    paho = next(c for c in b.components if c["name"] == "paho.mqtt.c")
    assert paho["version"] == PAHO_C
    assert "jochwacht:version-note" not in props(paho)
