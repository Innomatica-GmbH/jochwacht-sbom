"""#500: a Conan recipe is read from its syntax tree, never executed."""

from __future__ import annotations

from pathlib import Path

from jochwacht_sbom.sbom import conan_recipe
from jochwacht_sbom.sbom.scanner import scan_conanfile_py

RECIPE = '''
from conan import ConanFile
import os

class App(ConanFile):
    requires = "zlib/1.3.1", "fmt/[>=10 <11]"
    tool_requires = ["cmake/[>=3.25]"]

    def requirements(self):
        self.requires("openssl/3.4.1@acme/stable")
        if self.options.with_ssh:
            self.requires("libssh2/1.11.0")
        self.requires(f"spdlog/[>=1.14 <2]")
        self.requires(os.environ["PKG"])
        for name in ("a/1", "b/2"):
            self.requires(name)
        raise SystemExit("never executed")

    def build_requirements(self):
        self.test_requires("gtest/1.15.0")
        self.tool_requires(self.tested_reference_str)
'''


def test_only_literals_are_read_and_nothing_runs() -> None:
    r = conan_recipe.read(RECIPE)
    got = [(q.ref, q.role, q.condition) for q in r.requirements]
    assert got == [
        ("zlib/1.3.1", "requires", ""), ("fmt/[>=10 <11]", "requires", ""),
        ("cmake/[>=3.25]", "tool_requires", ""),
        ("openssl/3.4.1@acme/stable", "requires", ""),
        ("libssh2/1.11.0", "requires", "if self.options.with_ssh"),
        ("spdlog/[>=1.14 <2]", "requires", ""),
        ("gtest/1.15.0", "test_requires", ""),
    ]
    # os.environ[...] and the loop variable; tested_reference_str is the own package
    assert r.dynamic == 2


def test_the_components_and_their_roles(tmp_path: Path) -> None:
    recipe = tmp_path / "conanfile.py"
    recipe.write_text(RECIPE, encoding="utf-8")
    deps = {d.name: d for d in scan_conanfile_py(recipe)}
    assert (deps["fmt"].version, deps["fmt"].declared_range) == ("", ">=10 <11")
    assert deps["openssl"].purl == "pkg:conan/openssl@3.4.1?channel=stable&user=acme"
    assert (deps["libssh2"].scope, deps["libssh2"].condition) == \
        ("optional", "conanfile.py: if self.options.with_ssh")
    assert deps["cmake"].scope == deps["gtest"].scope == "excluded"
    assert deps["zlib"].scope == ""


def test_a_recipe_that_is_no_python_is_named(tmp_path: Path) -> None:
    recipe = tmp_path / "conanfile.py"
    recipe.write_text("class (:\n", encoding="utf-8")
    assert scan_conanfile_py(recipe) == []


def test_a_jinja_template_for_conan_new_is_no_recipe() -> None:
    """Story 492: masl 7a59e1f's template for `conan new` ({% if requires
    is defined %}) was named as not understood since the walk reaches it."""
    from jochwacht_sbom.core import tree

    template = (Path(__file__).resolve().parent / "fixtures" / "masl_7a59e1f_conan_template"
                / "conan-config" / "templates" / "command" / "new" / "masl-domain"
                / "conanfile.py")
    recipe = conan_recipe.read(template.read_text(encoding="utf-8"))
    assert recipe.requirements == [] and recipe.dynamic == 0
    before = len(tree.not_understood())
    assert scan_conanfile_py(template) == []
    assert len(tree.not_understood()) == before


def test_no_python_without_jinja_is_still_named(tmp_path: Path) -> None:
    """Counter-check: only Jinja makes a file a template."""
    import pytest

    with pytest.raises(SyntaxError):
        conan_recipe.read("class (:\n")
