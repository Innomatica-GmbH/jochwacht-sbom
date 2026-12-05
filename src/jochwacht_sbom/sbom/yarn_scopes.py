"""What a yarn.lock ships and what only development needs (#491).

yarn.lock marks nothing as dev, neither Classic (v1) nor Berry (v2+). The
package.json files of the project say it: ``dependencies`` and
``optionalDependencies`` ship, ``devDependencies`` do not. From those roots
the entries of the lockfile are followed through their own
``dependencies`` and ``optionalDependencies``; what only devDependencies
reach is development. Decided by Ivan 05.12.2026: this graph stays
internal, it decides "shipped or development" and nothing else; the bill
carries no graph.

An entry no root reaches (a root's range not in the lockfile, an orphan)
keeps the default: shipped. Only what is proven dev-only is excluded.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

#: a dependency line under "dependencies:" — v1 `name "range"`, Berry
#: `name: "npm:range"` or `name: range`; the name may be quoted
_DEP_LINE = re.compile(r'^\s{4}"?(@?[^"\s:]+)"?:?\s+"?([^"]*)"?\s*$')
_SECTION = re.compile(r"^\s{2}(\w+):?\s*$")
_VERSION = re.compile(r'^\s{2}version:?\s+"?([^"\s]+)"?\s*$')

#: the sections of an entry that are followed: what it needs to run
_FOLLOWED = ("dependencies", "optionalDependencies")

DEV_REASON = "yarn.lock: reached only from devDependencies of package.json, not shipped"


@dataclass
class _Entry:
    name: str
    version: str
    needs: list[tuple[str, str]] = field(default_factory=list)   # (name, range)


@dataclass
class YarnScopes:
    """The scope of each ``name@version`` of one yarn.lock."""

    lock: Path
    #: why no scope could be told apart, "" when it could
    unsupported: str = ""
    _entries: dict[str, _Entry] = field(default_factory=dict)      # by version key
    _by_descriptor: dict[str, str] = field(default_factory=dict)   # descriptor → key

    @classmethod
    def read(cls, lock: Path, lines: list[str]) -> YarnScopes:
        scopes = cls(lock)
        scopes._parse(lines)
        return scopes

    # -- the lockfile ---------------------------------------------------------

    def _parse(self, lines: list[str]) -> None:
        descriptors: list[str] = []
        entry: _Entry | None = None
        section = ""
        for line in lines:
            if not line.strip() or line.startswith("#"):
                continue
            if not line.startswith(" "):
                descriptors = _descriptors(line)
                entry, section = None, ""
                continue
            version = _VERSION.match(line)
            if version and descriptors:
                name = _name_of(descriptors[0])
                key = f"{name}@{version.group(1)}"
                entry = self._entries.setdefault(key, _Entry(name, version.group(1)))
                for descriptor in descriptors:
                    self._by_descriptor[descriptor] = key
                continue
            head = _SECTION.match(line)
            if head:
                section = head.group(1)
                continue
            dep = _DEP_LINE.match(line)
            if dep and entry is not None and section in _FOLLOWED:
                entry.needs.append((dep.group(1), dep.group(2)))

    def _find(self, name: str, spec: str) -> str | None:
        """The entry a name and range resolve to: v1 "name@range", Berry
        "name@npm:range" (older Berry writes the range without npm:)."""
        for descriptor in (f"{name}@{spec}", f"{name}@npm:{spec}"):
            if descriptor in self._by_descriptor:
                return self._by_descriptor[descriptor]
        return None

    # -- the project ------------------------------------------------------------

    def decide(self, test_material: object) -> dict[str, str]:
        """``name@version`` → "excluded" for what only development reaches.
        *test_material* tells whether a path part is test material (a
        workspace there ships nothing, as with pnpm, #490)."""
        roots = self._package_files()
        if not roots:
            self.unsupported = "no package.json beside it"
            return {}
        starts: dict[str, list[str]] = {"ship": [], "dev": []}
        for path, data in roots:
            rel = path.parent.relative_to(self.lock.parent).parts
            test = any(test_material(part) for part in rel)  # type: ignore[operator]
            for section, kind in (("dependencies", "dev" if test else "ship"),
                                  ("optionalDependencies", "dev" if test else "ship"),
                                  ("devDependencies", "dev")):
                refs = data.get(section)
                for name, spec in (refs.items() if isinstance(refs, dict) else ()):
                    key = self._find(name, str(spec))
                    if key:
                        starts[kind].append(key)
        shipped = self._walk(starts["ship"])
        return {key: "excluded" for key in self._walk(starts["dev"]) - shipped}

    def _walk(self, starts: list[str]) -> set[str]:
        seen: set[str] = set()
        todo = list(starts)
        while todo:
            key = todo.pop()
            if key in seen or key not in self._entries:
                continue
            seen.add(key)
            for name, spec in self._entries[key].needs:
                found = self._find(name, spec)
                if found:
                    todo.append(found)
        return seen

    def _package_files(self) -> list[tuple[Path, dict[str, object]]]:
        """package.json beside the lockfile and of its workspaces."""
        root = self.lock.parent / "package.json"
        data = _json(root)
        if data is None:
            return []
        out = [(root, data)]
        patterns = data.get("workspaces")
        if isinstance(patterns, dict):
            patterns = patterns.get("packages")
        for pattern in patterns if isinstance(patterns, list) else ():
            if not isinstance(pattern, str) or ".." in Path(pattern).parts:
                continue
            for folder in sorted(self.lock.parent.glob(pattern)):
                member = folder / "package.json"
                if member != root and (found := _json(member)) is not None:
                    out.append((member, found))
        return out


def _descriptors(header: str) -> list[str]:
    """The descriptors of an entry header: `"a@^1", a@~1:` → [a@^1, a@~1]."""
    text = header.rstrip().removesuffix(":")
    return [part.strip().strip('"') for part in text.split(",") if part.strip()]


def _name_of(descriptor: str) -> str:
    at = descriptor.find("@", 1)
    return descriptor[:at] if at > 0 else descriptor


def _json(path: Path) -> dict[str, object] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        return None
    return data if isinstance(data, dict) else None
