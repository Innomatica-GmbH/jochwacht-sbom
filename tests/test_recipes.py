"""#525: recipes of image build systems, read from literals only."""

from __future__ import annotations

from pathlib import Path

from jochwacht_sbom.sbom import recipes


def _w(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_bitbake_name_version_and_literal_pv(tmp_path: Path) -> None:
    def one(name: str, text: str = "") -> tuple[str, str] | None:
        got = recipes.read_bitbake_recipe(_w(tmp_path / name, text), tmp_path)
        return (got[0].name, got[0].version) if got else None

    assert one("foo_1.2.bb") == ("foo", "1.2")
    assert one("foo_git.bb") == ("foo", "")
    assert one("bar_git.bb", 'PV = "3.4"\n') == ("bar", "3.4")
    assert one("baz_1.0.bb", 'PV = "1.0+git${SRCPV}"\n') == ("baz", "")
    assert one("qux_1.0.bb", 'PV = "${RPIFW_DATE}"\n') == ("qux", "")
    assert one("img.bb", "inherit core-image\n") is None
    assert one("img2.bb", "include recipes-core/images/core-image-base.bb\n") is None
    assert one("img3.bb", 'IMAGE_INSTALL += "x"\n') is None
    assert one("packagegroup-x.bb") is None


def test_a_bitbake_recipe_is_optional_with_its_reason(tmp_path: Path) -> None:
    [dep] = recipes.read_bitbake_recipe(_w(tmp_path / "r" / "a_1.0.bb", ""), tmp_path)
    assert (dep.scope, dep.purl) == ("optional", "pkg:yocto/a@1.0")
    assert dep.properties["not-resolved-reason"] == recipes.YOCTO_REASON
    assert dep.properties["recipe-file"] == "r/a_1.0.bb"


def test_buildroot_external_packages_and_defconfigs(tmp_path: Path) -> None:
    tree = tmp_path / "ext"
    desc = _w(tree / "external.desc", "name: EXT\n")
    _w(tree / "package" / "my-tool" / "my-tool.mk", "MY_TOOL_VERSION = 2.1\n"
       "MY_TOOL_SITE = https://example.org\n")
    _w(tree / "package" / "own" / "own.mk", "OWN_VERSION = 1\nOWN_SITE_METHOD = local\n")
    _w(tree / "package" / "empty" / "empty.mk", "EMPTY_VERSION =\nEMPTY_SITE = x\n")
    _w(tree / "package" / "var" / "var.mk", "VAR_VERSION = $(OTHER_VERSION)\n")
    _w(tree / "package" / "var" / "helper.mk", "HELPER_VERSION = 9\n")
    _w(tmp_path / "board" / "configs" / "b_defconfig", "BR2_PACKAGE_MY_TOOL=y\n")
    _w(tree / "configs" / "a_defconfig", "BR2_PACKAGE_MY_TOOL=y\n# BR2_PACKAGE_VAR is not set\n")
    got = {d.name: d for d in recipes.read_buildroot_external(desc, tmp_path)}
    assert sorted(got) == ["empty", "my-tool", "var"]
    assert got["my-tool"].version == "2.1"
    assert got["my-tool"].conditions == ["defconfig a_defconfig", "defconfig b_defconfig"]
    assert got["empty"].version == "" and got["var"].version == ""   # never the next line
    assert not got["var"].conditions


def test_openwrt_package_literals(tmp_path: Path) -> None:
    pkg = "include $(INCLUDE_DIR)/package.mk\n$(eval $(call BuildPackage,x))\n"
    a = _w(tmp_path / "a" / "Makefile", "PKG_NAME:=a\nPKG_VERSION:=1.0\n" + pkg)
    b = _w(tmp_path / "b" / "Makefile", "PKG_NAME:=b\nPKG_VERSION:=$(AV)\n" + pkg)
    c = _w(tmp_path / "c" / "Makefile", "PKG_NAME:=$(N)\n" + pkg)
    d = _w(tmp_path / "d" / "Makefile", "PKG_NAME:=d\nall:\n")
    assert [(x.name, x.version) for x in recipes.read_openwrt_package(a, tmp_path)] == \
        [("a", "1.0")]
    assert [(x.name, x.version) for x in recipes.read_openwrt_package(b, tmp_path)] == [("b", "")]
    assert recipes.read_openwrt_package(c, tmp_path) == []
    assert recipes.read_openwrt_package(d, tmp_path) == []
    assert recipes.is_openwrt_package_file(a) and not recipes.is_openwrt_package_file(d)


def test_openwrt_git_commit(tmp_path: Path) -> None:
    pkg = "include $(INCLUDE_DIR)/package.mk\n$(eval $(call BuildPackage,x))\n"
    a = _w(tmp_path / "a" / "Makefile", "PKG_NAME:=a\nPKG_SOURCE_PROTO:=git\n"
           "PKG_SOURCE_VERSION:=ABCDEF0123\n" + pkg)
    b = _w(tmp_path / "b" / "Makefile", "PKG_NAME:=b\nPKG_SOURCE_PROTO:=git\n"
           "PKG_SOURCE_VERSION:=v1.2\n" + pkg)
    c = _w(tmp_path / "c" / "Makefile", "PKG_NAME:=c\nPKG_SOURCE_VERSION:=abcdef0\n" + pkg)
    [da] = recipes.read_openwrt_package(a, tmp_path)
    assert da.properties["git-commit"] == "abcdef0123"
    for f in (b, c):        # a tag is no commit; no git source, no commit
        [d] = recipes.read_openwrt_package(f, tmp_path)
        assert "git-commit" not in d.properties
