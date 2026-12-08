"""What a CMake project fetches (FetchContent, ExternalProject, #474) and the
version it names, also through a variable the project sets to a literal (#698).

protobuf (cmake/abseil-cpp.cmake) fetches ``GIT_TAG "${abseil-cpp-version}"``
and sets ``set(abseil-cpp-version "20250814.1")`` once, in
cmake/dependencies.cmake: that is the version it states. A variable set
twice (assimp: ``TINYUSDZ_GIT_TAG`` per branch), an ``option()``, a ``CACHE``
entry (``-D`` overrides it) or a value that is itself a variable stays open:
which one the build takes is not in the files.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import TYPE_CHECKING

from jochwacht_sbom.core.file_limit import too_large

if TYPE_CHECKING:
    from jochwacht_sbom.sbom.scanner import Dependency

#: #541 (coordination 05.12.2026): a module's function may serve tests
#: only (vowpal_wabbit fetches googletest in cmake/VowpalWabbitUtils.cmake);
#: which calls it is not read. No name list decides.
CMAKE_MODULE_FETCH_REASON = "fetched in a CMake module; test-only use not determined"

_NAME = r"[A-Za-z0-9_.+-]+"
_SET = re.compile(r"\bset\s*\(\s*(" + _NAME + r")\s+([^()]*?)\s*\)", re.I)
_OPTION = re.compile(r"\b(?:cmake_dependent_)?option\s*\(\s*(" + _NAME + r")\b", re.I)
_REF = re.compile(r"\$\{(" + _NAME + r")\}")
_SKIP_DIRS = {"build", "node_modules", "_deps"}


class CMakeLiterals:
    """The variables a project sets exactly once, to one literal value."""

    _known: dict[str, dict[str, str]] = {}

    @classmethod
    def of(cls, root: Path | None) -> dict[str, str]:
        """Name -> value for *root* (read once per scanned folder)."""
        if root is None:
            return {}
        key = str(root.resolve())
        if key not in cls._known:
            cls._known[key] = cls._read(root)
        return cls._known[key]

    @staticmethod
    def _read(root: Path) -> dict[str, str]:
        seen: dict[str, list[str | None]] = {}
        for folder, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if not d.startswith(".") and d not in _SKIP_DIRS]
            for name in files:
                if name != "CMakeLists.txt" and not name.endswith(".cmake"):
                    continue
                path = Path(folder) / name
                if too_large(path):
                    continue
                try:
                    text = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                text = re.sub(r"#[^\n]*", "", text)
                for m in _OPTION.finditer(text):
                    seen.setdefault(m.group(1), []).append(None)
                for m in _SET.finditer(text):
                    seen.setdefault(m.group(1), []).append(CMakeLiterals._literal(m.group(2)))
        return {k: v[0] for k, v in seen.items() if len(v) == 1 and v[0]}

    @staticmethod
    def _literal(args: str) -> str | None:
        """The one literal value of ``set(NAME <args>)``, else None."""
        words = args.split()
        if words and words[-1] == "PARENT_SCOPE":
            words = words[:-1]
        if len(words) != 1 or "CACHE" in words:
            return None
        value = words[0].strip('"')
        if not value or "$" in value or ";" in value or '"' in value:
            return None
        return value

    @staticmethod
    def expand(content: str, values: dict[str, str]) -> str:
        """*content* with every ``${NAME}`` of *values* replaced."""
        if not values:
            return content
        return _REF.sub(lambda m: values.get(m.group(1), m.group(0)), content)

    @classmethod
    def forget(cls) -> None:
        """Drop what was read (a new run, a test)."""
        cls._known.clear()


class CMakeFetches:
    """FetchContent_Declare/_Populate and ExternalProject_Add that download
    (shared reader, #474) as components."""

    @staticmethod
    def declared(content: str, root: Path | None = None) -> list[Dependency]:
        from jochwacht_sbom.analyzer.parsers.cmake import fetch_content_declarations
        from jochwacht_sbom.sbom.scanner import Dependency, _make_purl

        text = CMakeLiterals.expand(content, CMakeLiterals.of(root))
        return [Dependency(
            name=decl.name,
            version=decl.version,
            ecosystem="cmake",
            purl=_make_purl("cmake", decl.name, decl.version),
            declared_range=decl.declared_range,
        ) for decl in fetch_content_declarations(text)]

    @classmethod
    def of_module(cls, path: Path, root: Path | None = None) -> list[Dependency]:
        """The fetches of a ``*.cmake`` module (#474): optional, with the
        reason that its use is not determined (#541)."""
        from jochwacht_sbom.core.log import get_logger

        try:
            deps = cls.declared(path.read_text(encoding="utf-8"), root)
        except OSError as exc:
            get_logger(__name__).warning("Failed to read %s: %s", path, exc)
            return []
        for dep in deps:
            dep.scope = "optional"
            dep.properties["not-resolved-reason"] = CMAKE_MODULE_FETCH_REASON
        return deps
