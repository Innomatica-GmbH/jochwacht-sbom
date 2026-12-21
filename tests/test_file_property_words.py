"""The three file properties carry the words of BSI TR-03183-2, all six of them."""

from __future__ import annotations

from dataclasses import dataclass

import pytest

from jochwacht_sbom.sbom.cdx_files import file_properties, says_archive

FLAGS = ("executable", "archive", "structured")


@dataclass(frozen=True)
class _File:
    executable: bool | None = None
    archive: bool | None = None
    structured: bool | None = None
    path: str = "bin/tool"
    origin: str = "build"


def _words(f: _File) -> dict[str, str]:
    props = {p["name"]: p["value"] for p in file_properties(f, "tool")}
    return {flag: props[f"bsi:component:{flag}"] for flag in FLAGS
            if f"bsi:component:{flag}" in props}


@pytest.mark.parametrize(("flag", "holds", "word"), [
    ("executable", True, "executable"), ("executable", False, "non-executable"),
    ("archive", True, "archive"), ("archive", False, "no archive"),
    ("structured", True, "structured"), ("structured", False, "unstructured"),
])
def test_a_proven_property_says_the_word_of_the_guideline(
        flag: str, holds: bool, word: str) -> None:
    assert _words(_File(**{flag: holds})) == {flag: word}


def test_an_unknown_property_is_left_out() -> None:
    assert _words(_File()) == {}


@pytest.mark.parametrize(("value", "archive"), [
    ("archive", True), ("true", True), ("no archive", False), ("false", False), (None, False),
])
def test_the_archive_property_is_read_in_the_old_and_the_new_words(
        value: str | None, archive: bool) -> None:
    assert says_archive(value) is archive
