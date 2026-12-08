"""The NuGet references of an MSBuild project, as MSBuild evaluates them (#693).

Measured 08.12.2026: a project gets ``<PackageReference>`` items and the
properties their versions name from more than its own file — from the
nearest ``Directory.Build.props`` and ``Directory.Build.targets`` above it
and from the files these ``<Import>``. Polly's test projects take xunit,
Shouldly and the analyzers from ``eng/Test.targets`` (imported as
``eng/$(ProjectType).targets``); dotnet/iot writes
``Version="$(SystemIOPortsPackageVersion)"``. Reading the project file alone
lost 11 of Polly's 41 packages.

Nothing is run. The evaluation is literal and in MSBuild's order:

1. properties and imports, file by file in document order
   (Directory.Build.props, the project, Directory.Build.targets);
2. then the items of every file read, with the final properties.

A property set under a condition is unknown, except the default pattern
``Condition="'$(X)' == ''"``. A path or version that names a property no
read file sets, a property function, a wildcard or an SDK import is not
followed and not guessed: the reference stays without a version, with the
reason. An import under any other condition than ``Exists(...)`` or
``'$(X)' != ''`` (with X set) makes its references optional, the condition
named. Only files inside the scanned folder are read.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from jochwacht_sbom.core import xmlsafe
from jochwacht_sbom.core.file_limit import too_large
from jochwacht_sbom.core.xmlsafe import Element, ParseError

_REF = re.compile(r"\$\(([A-Za-z_][\w.-]*)\)")
_OPEN = re.compile(r"\$\(|@\(|%\(")
_DEFAULT = re.compile(r"""^\s*['"]\$\(([\w.-]+)\)['"]\s*==\s*['"]{2}\s*$""")
_SET = re.compile(r"""^\s*['"]?\$\(([\w.-]+)\)['"]?\s*!=\s*['"]{2}\s*$""")
_EXISTS = re.compile(r"^\s*!?\s*Exists\s*\(.*\)\s*$", re.I)
_MAX_FILES = 64

#: The reason a reference stays without a version.
OPEN_REASON = "MSBuild: {what} is not set in the files read; not guessed"


def _tag(el: Element) -> str:
    tag = el.tag if isinstance(el.tag, str) else ""
    return tag.rsplit("}", 1)[-1]


@dataclass
class Reference:
    name: str
    raw: str                 # the version as written, after expansion
    written: str             # the version as written in the file
    source: str              # file of the item, relative to the root
    condition: str = ""      # MSBuild conditions this version depends on
    via: str = ""            # "PROP (file)" when a property gave the version


@dataclass
class MSBuildProject:
    """A project file evaluated literally inside *root*; without one, up to
    the file system's root as MSBuild searches (paths then relative to the
    project's folder)."""

    path: Path
    root: Path | None
    props: dict[str, tuple[str | None, str]] = field(default_factory=dict)
    #: (importing file, why): what this evaluation did not follow
    not_followed: list[tuple[Path, str]] = field(default_factory=list)
    _items: list[tuple[Element, Path, str]] = field(default_factory=list)
    _read: set[Path] = field(default_factory=set)

    def __post_init__(self) -> None:
        self.path = self.path.resolve()
        self.base = self.root.resolve() if self.root else self.path.parent
        self.root = self.root.resolve() if self.root else Path(self.path.anchor)
        for name in ("Directory.Build.props", "Directory.Packages.props", None,
                     "Directory.Build.targets"):
            target = self.path if name is None else self._nearest(name)
            if target is not None:
                self._file(target, "")

    # -- files ---------------------------------------------------------------

    def _nearest(self, name: str) -> Path | None:
        here = self.path.parent
        while True:
            if (here / name).is_file():
                return here / name
            if here == self.root or self.root not in here.parents:
                return None
            here = here.parent

    def relative(self, p: Path) -> str:
        return Path(os.path.relpath(p, self.base)).as_posix()

    def _file(self, path: Path, condition: str) -> None:
        if path in self._read or len(self._read) >= _MAX_FILES or too_large(path):
            return
        self._read.add(path)
        try:
            top = xmlsafe.parse(path).getroot()   # no DOCTYPE, no entities
        except (ParseError, OSError):
            self.not_followed.append((path, "MSBuild file not readable as XML"))
            return
        self._children(top, path, condition)

    def _children(self, parent: Element, path: Path, condition: str) -> None:
        for el in parent:
            t = _tag(el)
            if t == "PropertyGroup":
                for prop in el:
                    self._property(prop, path, el.get("Condition", ""))
            elif t == "Import":
                self._import(el, path, condition)
            elif t == "ImportGroup":
                inner = self._join(condition, el.get("Condition", ""))
                for imp in el:
                    if _tag(imp) == "Import":
                        self._import(imp, path, inner)
            elif t == "ItemGroup":
                self._items.append((el, path, self._join(condition, el.get("Condition", ""))))
            elif t == "Choose":
                # what a Choose sets depends on its When: properties unknown,
                # items conditional
                whens = [w.get("Condition", "") for w in el if _tag(w) == "When"]
                for branch in el:
                    cond = branch.get("Condition", "") if _tag(branch) == "When" else \
                        "none of: " + "; ".join(whens)
                    for group in branch:
                        if _tag(group) == "ItemGroup":
                            self._items.append((group, path, self._join(
                                condition, self._join(cond, group.get("Condition", "")))))
                        elif _tag(group) == "PropertyGroup":
                            for prop in group:
                                self.props[_tag(prop).lower()] = (None, self.relative(path))

    # -- properties ----------------------------------------------------------

    def expand(self, text: str, here: Path | None = None) -> str:
        """*text* with every ``$(NAME)`` this evaluation knows replaced."""
        here = here or self.path

        def one(m: re.Match[str]) -> str:
            key = m.group(1).lower()
            if key == "msbuildthisfiledirectory":
                return here.parent.as_posix() + "/"
            if key == "msbuildthisfile":
                return here.name
            if key == "msbuildprojectdirectory":
                return self.path.parent.as_posix()
            if key == "msbuildprojectname":
                return self.path.stem
            value = self.props.get(key, (None, ""))[0]
            return m.group(0) if value is None else value
        return _REF.sub(one, text)

    def _property(self, el: Element, path: Path, group_condition: str) -> None:
        if not isinstance(el.tag, str):
            return
        key = _tag(el).lower()
        cond = " and ".join(c for c in (group_condition, el.get("Condition", "")) if c)
        value = self.expand((el.text or "").strip(), path)
        known = None if _OPEN.search(value) else value
        if not cond:
            self.props[key] = (known, self.relative(path))
            return
        m = _DEFAULT.match(cond)
        if m and m.group(1).lower() == key:
            if key not in self.props:
                self.props[key] = (known, self.relative(path))
            return
        self.props[key] = (None, self.relative(path))

    # -- imports -------------------------------------------------------------

    @staticmethod
    def _join(a: str, b: str) -> str:
        return " and ".join(c for c in (a, b) if c)

    def _import(self, el: Element, path: Path, condition: str) -> None:
        if el.get("Sdk"):
            return   # the SDK's own files, outside the project
        written = el.get("Project", "")
        target = self.expand(written, path)
        if not written or _OPEN.search(target) or "*" in target:
            self.not_followed.append(
                (path, f"MSBuild import {written} not followed: its path is not set "
                       "in the files read"))
            return
        file = (path.parent / target).resolve()
        if not file.is_file():
            return   # an optional import that is not there
        if file != self.root and self.root not in file.parents:
            self.not_followed.append(
                (path, f"MSBuild import {written} not followed: outside the scanned folder"))
            return
        own = el.get("Condition", "")
        if own and (_EXISTS.match(own) or self._set(own)):
            own = ""
        self._file(file, self._join(condition, own))

    def _set(self, cond: str) -> bool:
        m = _SET.match(cond)
        return m is not None and bool(self.props.get(m.group(1).lower(), (None, ""))[0])

    # -- items ---------------------------------------------------------------

    @staticmethod
    def _version(el: Element) -> str:
        written = (el.get("VersionOverride") or el.get("Version") or "").strip()
        for child in el:
            if not written and _tag(child) in ("VersionOverride", "Version") and child.text:
                written = child.text.strip()
        return written

    def _ref(self, name: str, raw: str, path: Path, condition: str) -> Reference:
        m = _REF.fullmatch(raw.strip())
        value, where = self.props.get(m.group(1).lower(), (None, "")) if m else (None, "")
        via = f"{m.group(1)} ({where})" if m and value else ""
        return Reference(name, self.expand(raw, path), raw, self.relative(path),
                         condition, via)

    def references(self) -> list[Reference]:
        """The PackageReference items of every file read, in MSBuild's order.

        A version is a list of (version as written, condition, file): an
        ``Update=`` without a condition replaces it, one with a condition
        adds a variant (Polly: Microsoft.Bcl.TimeProvider 8.0.0, 9.0.0,
        10.0.0, 11.0.0 by target framework, 8.0.1 for .NET Framework).
        ``PackageVersion`` (Directory.Packages.props) gives the version of a
        reference without one. Each variant is one Reference with its
        condition; which one a build takes is not decided here."""
        central: dict[str, list[tuple[str, str, Path]]] = {}
        refs: dict[str, tuple[str, str, Path, list[tuple[str, str, Path]]]] = {}
        for group, path, condition in self._items:
            for el in group:
                tag = _tag(el)
                if tag not in ("PackageReference", "GlobalPackageReference", "PackageVersion"):
                    continue
                written = self._version(el)
                cond = self._join(condition, el.get("Condition", ""))
                table = central if tag == "PackageVersion" else None
                for name in self.expand(el.get("Include") or "", path).split(";"):
                    name = name.strip()
                    if not name or _OPEN.search(name):
                        continue
                    variants = [(written, "", path)] if written else []
                    if table is not None:
                        table[name.lower()] = variants
                    else:
                        refs[name.lower()] = (name, cond, path, variants)
                for name in self.expand(el.get("Update") or "", path).split(";"):
                    key = name.strip().lower()
                    target = central.get(key) if table is not None else \
                        refs[key][3] if key in refs else None
                    if not written or target is None:
                        continue
                    if not cond:
                        target.clear()
                    target.append((written, cond, path))
        out: list[Reference] = []
        for key, (name, cond, path, variants) in refs.items():
            variants = variants or central.get(key) or [("", "", path)]
            if len(variants) > 1:
                conds = [c for _, c, _ in variants if c]
                variants = [(v, c or "none of: " + "; ".join(conds), p) for v, c, p in variants]
            for written, vcond, vpath in variants:
                ref = self._ref(name, written, vpath, self._join(cond, vcond))
                ref.source = self.relative(path)
                out.append(ref)
        return out
