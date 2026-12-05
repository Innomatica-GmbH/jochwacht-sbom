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
"""

from __future__ import annotations

import ast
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


def read(text: str) -> Recipe:
    """The requirements of the recipe *text*; raises SyntaxError."""
    tree = ast.parse(text)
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
    return read(path.read_text(encoding="utf-8"))
