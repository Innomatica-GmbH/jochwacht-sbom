"""Static reading of a Conan recipe, conanfile.py (#500).

A recipe is Python. It is never executed here: the file is parsed with
:mod:`ast` and only string literals are taken over —

- the class attributes ``requires``, ``tool_requires``, ``build_requires``
  and ``test_requires`` (a string, or a tuple or list of strings);
- the calls ``self.requires(...)``, ``self.tool_requires(...)``,
  ``self.build_requires(...)`` and ``self.test_requires(...)`` whose first
  argument is a string literal (an f-string without a placeholder counts:
  nothing is filled in).

A literal below an ``if`` (or in a ``try``, a loop, a conditional
expression) is "optional" with its guard as the condition: whether it is
required depends on settings or options the recipe reads at build time. Everything
else — a name, a computed string, a loop variable — is counted per recipe
and named as not read. ``self.tested_reference_str`` is not counted: Conan
sets it to the package a test_package tests, the project's own.

Ranges and the roles of the sections are those of conanfile.txt (#493).

#698: a loop over the recipe's data, ``for req in self.conan_data["requirements"]:
self.requires(req)`` (CuraEngine), takes the entries of that key from the
``conandata.yml`` beside the recipe; their condition is the one around the
loop. A key the file does not hold stays not read.

Story 492: a conanfile.py with Jinja syntax (``{%`` or ``{{``) that is no
Python is a template for ``conan new`` (masl
docker/masl-dev/conan-config/templates/command/new/*/conanfile.py), not a
recipe: skipped, not named as not understood. A recipe that parses is read,
also with ``{{`` in an f-string.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

#: The method names and class attributes that require packages, and why
#: one does not ship (as the sections of conanfile.txt, #493).
ROLES = {
    "requires": "",
    "tool_requires": "a tool to build with, not shipped",
    "build_requires": "a tool to build with, not shipped",
    "test_requires": "needed for tests only, not shipped",
}

#: Conan's reference of the package a test_package tests: the project's own.
_OWN_REFERENCE = "tested_reference_str"

#: Jinja: a statement or an expression of a template
_JINJA = re.compile(r"\{%|\{\{")
_BRANCHES = (ast.If, ast.IfExp, ast.Try, ast.For, ast.While, ast.With,
             ast.Match, ast.comprehension)


@dataclass
class Requirement:
    ref: str
    role: str          # a key of ROLES
    #: the guard of a conditional literal ("if self.options.with_ssl"),
    #: "" when it is always required
    condition: str
    line: int


@dataclass
class Recipe:
    requirements: list[Requirement] = field(default_factory=list)
    #: requirements computed in Python, not read
    dynamic: int = 0


def _literal(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr) and all(
            isinstance(v, ast.Constant) and isinstance(v.value, str) for v in node.values):
        return "".join(v.value for v in node.values  # type: ignore[attr-defined]
                       if isinstance(v, ast.Constant))
    return None


def _own_reference(node: ast.AST) -> bool:
    return isinstance(node, ast.Attribute) and node.attr == _OWN_REFERENCE


def _data_loop(item: ast.AST, parents: dict[ast.AST, ast.AST]) -> tuple[ast.For, str] | None:
    """The ``for`` that binds *item* over ``self.conan_data["KEY"]`` (or
    ``.get("KEY")``), with KEY; None for anything else."""
    if not isinstance(item, ast.Name):
        return None
    up = parents.get(item)
    while up is not None and not isinstance(up, ast.FunctionDef):
        if isinstance(up, ast.For) and isinstance(up.target, ast.Name) \
                and up.target.id == item.id:
            it = up.iter
            if isinstance(it, ast.Call) and isinstance(it.func, ast.Attribute) \
                    and it.func.attr == "get" and it.args:
                key, data = it.args[0], it.func.value
            elif isinstance(it, ast.Subscript):
                key, data = it.slice, it.value
            else:
                return None
            if isinstance(data, ast.Attribute) and data.attr == "conan_data" \
                    and isinstance(key, ast.Constant) and isinstance(key.value, str):
                return up, key.value
            return None
        up = parents.get(up)
    return None


def read(text: str, conandata: dict[str, Any] | None = None) -> Recipe:
    """The requirements of the recipe *text*; raises SyntaxError (a Jinja
    template: no requirements). *conandata*
    is the recipe's conandata.yml, for loops over ``self.conan_data``."""
    conandata = conandata or {}
    try:
        tree = ast.parse(text)
    except SyntaxError:
        if _JINJA.search(text):
            return Recipe()     # Story 492: a template for conan new, no recipe
        raise
    recipe = Recipe()
    parents: dict[ast.AST, ast.AST] = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[child] = node

    def condition(node: ast.AST) -> str:
        """The guard of the nearest branch around *node*, or ""."""
        up = parents.get(node)
        while up is not None and not isinstance(up, ast.ClassDef):
            if isinstance(up, (ast.If, ast.While)):
                return f"{'if' if isinstance(up, ast.If) else 'while'} {ast.unparse(up.test)}"
            if isinstance(up, ast.IfExp):
                return f"if {ast.unparse(up.test)}"
            if isinstance(up, _BRANCHES):
                return type(up).__name__.lower()
            up = parents.get(up)
        return ""

    def take(value: ast.AST, role: str, node: ast.AST) -> None:
        cond = condition(node)
        items = value.elts if isinstance(value, (ast.Tuple, ast.List)) else [value]
        for item in items:
            ref = _literal(item)
            if ref is not None:
                recipe.requirements.append(Requirement(ref.strip(), role, cond, item.lineno))
            elif (loop := _data_loop(item, parents)) is not None \
                    and isinstance(entries := conandata.get(loop[1]), list) \
                    and entries and all(isinstance(e, str) for e in entries):
                recipe.requirements.extend(Requirement(e.strip(), role, condition(loop[0]),
                                                       item.lineno) for e in entries)
            elif not _own_reference(item):
                recipe.dynamic += 1

    for node in ast.walk(tree):
        # class attributes: requires = "zlib/1.3", ("a/1", "b/2")
        if isinstance(node, ast.ClassDef):
            for stmt in node.body:
                targets: list[Any] = []
                value = None
                if isinstance(stmt, ast.Assign):
                    targets, value = stmt.targets, stmt.value
                elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                    targets, value = [stmt.target], stmt.value
                for target in targets:
                    if isinstance(target, ast.Name) and target.id in ROLES and value is not None:
                        take(value, target.id, stmt)
        # self.requires("zlib/1.3"), self.tool_requires(...)
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
              and node.func.attr in ROLES and isinstance(node.func.value, ast.Name)
              and node.func.value.id == "self"):
            if node.args:
                take(node.args[0], node.func.attr, node)
            else:
                recipe.dynamic += 1
    recipe.requirements.sort(key=lambda q: q.line)   # as the recipe reads
    return recipe


def read_file(path: Path) -> Recipe:
    return read(path.read_text(encoding="utf-8"), _conandata(path.parent / "conandata.yml"))


def _conandata(path: Path) -> dict[str, Any]:
    """conandata.yml beside a recipe, {} when there is none or it is unreadable."""
    import yaml

    from jochwacht_sbom.core.file_limit import too_large

    if not path.is_file() or too_large(path):
        return {}
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return {}
    return data if isinstance(data, dict) else {}
