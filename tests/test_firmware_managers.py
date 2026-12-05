"""#473: the forms of idf_component.yml, dependencies.lock, platformio.ini,
library.json and library.properties beyond the real fixtures (stories 473)."""

from __future__ import annotations

from pathlib import Path

from jochwacht_sbom.sbom.firmware_managers import (
    read_idf_lock,
    read_idf_manifest,
    read_library_json,
    read_library_properties,
    read_platformio_ini,
)


def _write(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _rows(deps: list) -> list[tuple[str, str, str | None, str]]:
    return [(d.name, d.version, d.purl, d.declared_range) for d in deps]


def test_lib_deps_in_every_form(tmp_path: Path) -> None:
    ini = _write(tmp_path, "platformio.ini", """
[common]
lib_deps = bblanchon/ArduinoJson @ ^6.21.3 ; a comment
[env:a]
lib_deps =
    ${common.lib_deps}
    fastled/FastLED@==3.5.0
    https://github.com/me-no-dev/ESPAsyncWebServer.git#v1.2.4
    https://github.com/someone/lib.git#main
    Wire
    mylib=https://example.org/mylib-1.0.zip
    symlink://../local
    bblanchon/ArduinoJson @ ^6.21.3, adafruit/Adafruit GFX Library @ 1.11.9
""")
    assert _rows(read_platformio_ini(ini)) == [
        ("ArduinoJson", "", "pkg:generic/bblanchon/ArduinoJson", "^6.21.3"),
        ("FastLED", "3.5.0", "pkg:generic/fastled/FastLED@3.5.0", ""),
        ("ESPAsyncWebServer", "1.2.4",
         "pkg:github/me-no-dev/ESPAsyncWebServer@v1.2.4", ""),
        ("lib", "", "pkg:github/someone/lib", "branch:main"),
        ("Wire", "", "pkg:generic/Wire", ""),
        # #519: another host's archive keeps its URL apart
        ("mylib", "", "pkg:generic/mylib?download_url=https%3A%2F%2Fexample.org%2Fmylib-1.0.zip",
         ""),
        ("Adafruit GFX Library", "1.11.9",
         "pkg:generic/adafruit/Adafruit%20GFX%20Library@1.11.9", ""),
    ]



def test_archives_are_their_repository_at_a_ref(tmp_path: Path) -> None:
    # #519: the file name of an archive is no name (meshtastic 093b8fd)
    ini = _write(tmp_path, "platformio.ini", """
[env]
lib_deps =
    https://github.com/adafruit/Adafruit_AHTX0/archive/refs/tags/2.0.6.zip
    https://github.com/adafruit/Adafruit_BME680/archive/refs/tags/2.0.6.zip
    https://github.com/meshtastic/OneButton/archive/fa352d668c53f290cfa480a5f79ad422cd828c70.zip
    https://github.com/nanopb/nanopb/archive/0.4.93.zip
    Adafruit NeoPixel=https://github.com/p3p/Adafruit_NeoPixel/archive/c6b319f447.zip
    https://github.com/x/y/archive/refs/heads/1.0.tar.gz
    https://github.com/o/plat/releases/download/55.03.312-1/plat.zip
    https://gitlab.com/hamishcunningham/unphonelibrary/-/archive/meshtastic/u-meshtastic.zip
    https://gitlab.com/g/sub/lib/-/archive/v1.2.0/lib-v1.2.0.tar.gz
""")
    sha = "fa352d668c53f290cfa480a5f79ad422cd828c70"
    assert _rows(read_platformio_ini(ini)) == [
        ("Adafruit_AHTX0", "2.0.6", "pkg:github/adafruit/Adafruit_AHTX0@2.0.6", ""),
        ("Adafruit_BME680", "2.0.6", "pkg:github/adafruit/Adafruit_BME680@2.0.6", ""),
        ("OneButton", sha, f"pkg:github/meshtastic/OneButton@{sha}", ""),
        ("nanopb", "0.4.93", "pkg:github/nanopb/nanopb@0.4.93", ""),
        ("Adafruit NeoPixel", "c6b319f447", "pkg:github/p3p/Adafruit_NeoPixel@c6b319f447", ""),
        ("y", "", "pkg:github/x/y", "branch:1.0"),                 # a branch named 1.0
        ("plat", "55.03.312-1", "pkg:github/o/plat@55.03.312-1", ""),   # a release's tag
        ("unphonelibrary", "", "pkg:gitlab/hamishcunningham/unphonelibrary",
         "branch:meshtastic"),
        ("lib", "1.2.0", "pkg:gitlab/g/sub/lib@v1.2.0", ""),
    ]


def test_library_json_as_a_list(tmp_path: Path) -> None:
    path = _write(tmp_path, "library.json", """{"name": "Me", "version": "1.0.0",
      "dependencies": [{"owner": "bblanchon", "name": "ArduinoJson", "version": "6.21.3"},
                       {"name": "Other", "version": "https://github.com/o/Other.git#v2.0.0"},
                       {"name": "Loose"}]}""")
    assert _rows(read_library_json(path)) == [
        ("ArduinoJson", "6.21.3", "pkg:generic/bblanchon/ArduinoJson@6.21.3", ""),
        ("Other", "2.0.0", "pkg:github/o/Other@v2.0.0", ""),
        ("Loose", "", "pkg:generic/Loose", ""),
    ]


def test_depends_with_versions(tmp_path: Path) -> None:
    path = _write(tmp_path, "library.properties",
                  "name=Me\nversion=1.0.0\n"
                  "depends=Adafruit Unified Sensor (=1.1.14), ArduinoJson (>=6.0.0), WiFi\n")
    assert _rows(read_library_properties(path)) == [
        ("Adafruit Unified Sensor", "1.1.14",
         "pkg:generic/Adafruit%20Unified%20Sensor@1.1.14", ""),
        ("ArduinoJson", "", "pkg:generic/ArduinoJson", ">=6.0.0"),
        ("WiFi", "", "pkg:generic/WiFi", ""),
    ]


def test_idf_manifest_git_path_and_default_namespace(tmp_path: Path) -> None:
    path = _write(tmp_path, "main/idf_component.yml", """
dependencies:
  mdns: "1.2.3"
  espressif/led_strip:
    version: "^2.5"
  own:
    path: ../components/own
  remote:
    git: https://github.com/o/remote.git
    version: 0a1b2c3d4e5f60718293a4b5c6d7e8f901234567
""")
    assert _rows(read_idf_manifest(path, tmp_path)) == [
        ("mdns", "1.2.3", "pkg:generic/espressif/mdns@1.2.3", ""),
        ("led_strip", "", "pkg:generic/espressif/led_strip", "^2.5"),
        ("remote", "0a1b2c3d4e5f60718293a4b5c6d7e8f901234567",
         "pkg:github/o/remote@0a1b2c3d4e5f60718293a4b5c6d7e8f901234567", ""),
    ]


def test_a_lock_above_the_manifest_is_read_instead(tmp_path: Path) -> None:
    path = _write(tmp_path, "components/a/idf_component.yml",
                  "dependencies:\n  lvgl/lvgl: '^9.2.2'\n")
    _write(tmp_path, "dependencies.lock", "dependencies: {}\nmanifest_hash: x\n")
    assert read_idf_manifest(path, tmp_path) == []
    # a lock outside the scanned folder does not count
    assert [d.name for d in read_idf_manifest(path, tmp_path / "components")] == ["lvgl"]


def test_lock_git_and_local_sources(tmp_path: Path) -> None:
    path = _write(tmp_path, "dependencies.lock", """
dependencies:
  remote:
    source:
      git: https://github.com/o/remote.git
      type: git
    version: 0a1b2c3d4e5f60718293a4b5c6d7e8f901234567
  own:
    source:
      path: /x/components/own
      type: local
    version: '*'
direct_dependencies: [remote, own]
manifest_hash: abc
""")
    assert _rows(read_idf_lock(path)) == [
        ("remote", "0a1b2c3d4e5f60718293a4b5c6d7e8f901234567",
         "pkg:github/o/remote@0a1b2c3d4e5f60718293a4b5c6d7e8f901234567", ""),
    ]


def test_another_dependencies_lock_is_left_alone(tmp_path: Path) -> None:
    path = _write(tmp_path, "dependencies.lock", "dependencies:\n  foo: 1.0\n")
    assert read_idf_lock(path) == []


def test_extra_configs_are_read_inside_their_folder(tmp_path: Path) -> None:
    # #518: globs, the same INI format; nothing above the folder
    from jochwacht_sbom.core import tree

    tree.reset_unreadable()
    _write(tmp_path, "ini/a.ini", "[env:a]\nlib_deps = owner/A@1.0\n")
    _write(tmp_path, "ini/b.ini", "[env:b]\nlib_deps = owner/B@2.0\ncustom_x.OPT = owner/C@3\n")
    _write(tmp_path.parent, "outside.ini", "[env:o]\nlib_deps = owner/O@1\n")
    ini = _write(tmp_path, "platformio.ini", f"""
[platformio]
extra_configs =
    ini/*.ini
    ../outside.ini
    {tmp_path.parent / "outside.ini"}
[env]
lib_deps = owner/Main@0.1
""")
    assert [d.name for d in read_platformio_ini(ini)] == ["Main", "A", "B"]
    why = {p.name: w for p, w in tree.not_understood()}
    assert why["platformio.ini"] == "extra_configs ../outside.ini: outside its folder, not read"
    assert why["b.ini"].startswith("1 entry ([features], custom_*) name libraries")
    tree.reset_unreadable()


def test_idf_rules_matches_and_require_no(tmp_path: Path) -> None:
    # #520
    yml = _write(tmp_path, "main/idf_component.yml", """
dependencies:
  idf: ">=5.0"
  espressif/plain: "1.0.0"
  espressif/ruled:
    version: "^1.1.0"
    rules:
      - if: "target in [esp32p4]"
      - if: "idf_version >=5.3"
  espressif/matched:
    matches:
      - if: "idf_version >=5.4"
        version: "2.0.0"
      - if: "idf_version <5.4"
        version: "1.0.0"
  espressif/board:
    version: "3.0.*"
    require: "no"
  espressif/private:
    version: "1.0.0"
    require: private
""")
    got = {d.name: (d.scope, d.condition) for d in read_idf_manifest(yml)}
    assert got == {
        "esp-idf": ("", ""),
        "plain": ("", ""),
        "ruled": ("optional", "if: target in [esp32p4]; if: idf_version >=5.3"),
        "matched": ("optional", "matches: idf_version >=5.4 → 2.0.0 | idf_version <5.4 → 1.0.0"),
        "board": ("optional", "require: no"),
        "private": ("", ""),
    }


def test_a_lock_wins_over_rules_in_the_manifest(tmp_path: Path) -> None:
    # #520: the lock is resolved for its target; the manifest's rules are
    # not read where one covers it, its entry is what the lock says
    from jochwacht_sbom.sbom.scanner import scan_directory_recursive

    _write(tmp_path, "main/idf_component.yml", """
dependencies:
  espressif/ip101:
    version: "^1.1.0"
    rules:
      - if: "target in [esp32p4]"
""")
    _write(tmp_path, "dependencies.lock", """
dependencies:
  espressif/ip101:
    component_hash: null
    source: {registry_url: "https://components.espressif.com", type: service}
    version: 1.2.0
manifest_hash: x
target: esp32p4
version: 2.0.0
""")
    deps = [d for d in scan_directory_recursive(tmp_path, max_depth=5) if d.name == "ip101"]
    assert [(d.version, d.scope, d.condition) for d in deps] == [("1.2.0", "required", "")]



def test_platformio_components_are_their_purls() -> None:
    # #519: one name and one version from two sources are two components;
    # another ecosystem keeps its name and version as identity
    from jochwacht_sbom.sbom.scanner import Dependency, merge_same

    deps = [Dependency(name="Lib", version="1.0", ecosystem="platformio",
                       purl="pkg:github/fork/Lib@1.0"),
            Dependency(name="Lib", version="1.0", ecosystem="platformio",
                       purl="pkg:generic/owner/Lib@1.0"),
            Dependency(name="Lib", version="1.0", ecosystem="platformio",
                       purl="pkg:github/fork/Lib@1.0"),
            Dependency(name="x", version="1", ecosystem="pypi", purl="pkg:pypi/x@1"),
            Dependency(name="x", version="1", ecosystem="pypi", purl="pkg:pypi/X@1")]
    assert [d.purl for d in merge_same(deps)] == [
        "pkg:github/fork/Lib@1.0", "pkg:generic/owner/Lib@1.0", "pkg:pypi/x@1"]



def test_platform_and_platform_packages(tmp_path: Path) -> None:
    # #522
    ini = _write(tmp_path, "platformio.ini", """
[base]
platform = atmelavr@~4.0.1
[env:a]
platform =
  # a comment line
  https://github.com/o/platform-x/releases/download/1.2-3/platform-x.zip
platform_packages =
  platformio/framework-arduinoststm32@https://github.com/stm32duino/Arduino_Core_STM32/archive/2.10.1.zip
  platformio/toolchain-gccarmnoneeabi@1.120301.0
  tool-stm32duino
  ${base.platform_packages}
""")
    got = [(d.name, d.version, d.purl, d.scope, d.declared_range, d.properties.get("platform", ""))
           for d in read_platformio_ini(ini)]
    assert got == [
        ("atmelavr", "", "pkg:generic/platformio/atmelavr", "", "~4.0.1", "platformio"),
        ("platform-x", "1.2-3", "pkg:github/o/platform-x@1.2-3", "", "", "platformio"),
        ("framework-arduinoststm32", "2.10.1",
         "pkg:github/stm32duino/Arduino_Core_STM32@2.10.1", "", "", ""),
        ("toolchain-gccarmnoneeabi", "1.120301.0",
         "pkg:generic/platformio/toolchain-gccarmnoneeabi@1.120301.0", "excluded", "", ""),
        ("tool-stm32duino", "", "pkg:generic/platformio/tool-stm32duino", "excluded", "", ""),
    ]


def test_board_sections_make_optional(tmp_path: Path) -> None:
    # #523
    many = "\n".join(f"[env:b{i}]\nlib_deps = o/Many@1\n" for i in range(7))
    ini = _write(tmp_path, "platformio.ini", f"""
[env]
lib_deps = o/Every@1
[base]
lib_deps = o/Base@1
platform_packages = platformio/toolchain-x@1
[env:a]
extends = base
lib_deps = o/OnlyA@1
[env:b]
lib_deps = o/OnlyB@1, o/OnlyA@1
{many}
""")
    got = {d.name: (d.scope, d.condition) for d in read_platformio_ini(ini)}
    assert got["Every"] == ("", "") and got["Base"] == ("", "")
    assert got["toolchain-x"] == ("excluded", "")
    assert got["OnlyA"] == ("optional", "env:a, env:b")
    assert got["OnlyB"] == ("optional", "env:b")
    assert got["Many"] == ("optional", ", ".join(f"env:b{i}" for i in range(7)))
    many_dep = next(d for d in read_platformio_ini(ini) if d.name == "Many")
    assert many_dep.conditions == [f"env:b{i}" for i in range(7)]
    one = _write(tmp_path / "one", "platformio.ini", "[env:only]\nlib_deps = o/L@1\n")
    assert [(d.scope, d.condition) for d in read_platformio_ini(one)] == [("", "")]


def test_component_hash_is_a_property(tmp_path: Path) -> None:
    # #524: a SHA-256 over the files; null (idf) and other forms are left out
    h = "A" * 64
    lock = _write(tmp_path, "dependencies.lock", f"""
dependencies:
  espressif/a:
    component_hash: {h}
    source: {{type: service}}
    version: 1.0.0
  espressif/b:
    component_hash: not-a-sha
    source: {{type: service}}
    version: 1.0.0
  idf:
    component_hash: null
    source: {{type: idf}}
    version: 5.4.0
manifest_hash: x
""")
    got = {d.name: d.properties.get("idf-component-hash") for d in read_idf_lock(lock)}
    assert got == {"a": "a" * 64, "b": None, "esp-idf": None}
    assert not [d for d in read_idf_lock(lock) if d.hashes]



def test_a_range_stated_once_stays(tmp_path: Path) -> None:
    # #522: one purl from a bare and a ranged entry (Marlin: atmelavr)
    ini = _write(tmp_path, "platformio.ini",
                 "[a]\nplatform = atmelavr\n[b]\nplatform = atmelavr@~4.0.1\n")
    [avr] = read_platformio_ini(ini)
    assert (avr.purl, avr.declared_range) == ("pkg:generic/platformio/atmelavr", "~4.0.1")
