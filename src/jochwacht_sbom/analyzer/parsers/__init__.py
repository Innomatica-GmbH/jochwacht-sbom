"""Deterministic build-file parsers.

Each parser module exposes a ``parse(content: str) -> list[str]`` function
that extracts dependency names from a specific build-file format.

The ``PARSERS`` dict maps file_type → parse function, matching the types
used by ``scanner.BUILD_FILE_PATTERNS``.
"""

from __future__ import annotations

from collections.abc import Callable

from jochwacht_sbom.analyzer.parsers.autotools import parse as parse_autotools
from jochwacht_sbom.analyzer.parsers.cargo import parse as parse_cargo
from jochwacht_sbom.analyzer.parsers.cmake import parse as parse_cmake
from jochwacht_sbom.analyzer.parsers.configure import parse as parse_configure
from jochwacht_sbom.analyzer.parsers.gomod import parse as parse_go
from jochwacht_sbom.analyzer.parsers.gradle import parse as parse_gradle
from jochwacht_sbom.analyzer.parsers.makefile import parse as parse_make
from jochwacht_sbom.analyzer.parsers.maven import parse as parse_maven
from jochwacht_sbom.analyzer.parsers.meson import parse as parse_meson
from jochwacht_sbom.analyzer.parsers.python import parse as parse_python

# Maps file_type (from scanner.BUILD_FILE_PATTERNS) → parser function
PARSERS: dict[str, Callable[[str], list[str]]] = {
    "cmake": parse_cmake,
    "meson": parse_meson,
    "cargo": parse_cargo,
    "go": parse_go,
    "python": parse_python,
    "gradle": parse_gradle,
    "maven": parse_maven,
    "autotools": parse_autotools,
    "configure": parse_configure,
    "make": parse_make,
    "conan": parse_cmake,  # conanfile.py/txt handled separately; fallback to cmake
}
