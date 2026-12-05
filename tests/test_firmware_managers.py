"""#473: the forms of idf_component.yml, dependencies.lock, platformio.ini,
library.json and library.properties beyond the real fixtures (stories 473)."""

from __future__ import annotations

from pathlib import Path

from jochwacht_sbom.sbom.firmware_managers import (
    PIO_BARE_REASON,
    PIO_NO_BOARD_REASON,
    _pio_option,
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
        # #532: [base] is reached by no board (env:a does not extend it)
        ("atmelavr", "", "pkg:generic/platformio/atmelavr", "excluded", "~4.0.1", "platformio"),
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
    # #532 (PlatformIO 6.2.0 says the same): every board sets its own
    # lib_deps, so [env]'s and [base]'s reach none
    assert got["Every"] == ("excluded", "") and got["Base"] == ("excluded", "")
    assert got["toolchain-x"] == ("excluded", "")
    assert got["OnlyA"] == ("optional", "env:a, env:b")
    assert got["OnlyB"] == ("optional", "env:b")
    assert got["Many"] == ("optional", ", ".join(f"env:b{i}" for i in range(7)))
    many_dep = next(d for d in read_platformio_ini(ini) if d.name == "Many")
    assert many_dep.conditions == [f"env:b{i}" for i in range(7)]
    one = _write(tmp_path / "one", "platformio.ini", "[env:only]\nlib_deps = o/L@1\n")
    assert [(d.scope, d.condition) for d in read_platformio_ini(one)] == [("", "")]


def test_extends_and_references_as_platformio(tmp_path: Path) -> None:
    # #532: expectations from PlatformIO 6.2.0's own ProjectConfig on this file
    ini = _write(tmp_path, "platformio.ini", """
[env]
lib_deps = o/Every@1
platform = p0
[common]
lib_deps = o/Common@1
[base]
lib_deps = ${common.lib_deps}
  o/Base@1
platform = p1
[other]
platform = p2
lib_deps = o/Other@1
[unused]
lib_deps = o/Unused@1
[env:a]
extends = base, other
[env:b]
extends = other, base
lib_deps = ${env.lib_deps}
  ${this.custom_X}
custom_X = o/ThisX@1
[env:c]
""")
    got = {d.name: (d.scope, d.conditions, d.scope_reason) for d in read_platformio_ini(ini)}
    assert got["Every"][:2] == ("optional", ["env:b", "env:c"])
    assert got["ThisX"][:2] == ("optional", ["env:b"])     # only through ${this.…}
    assert got["Other"][:2] == ("optional", ["env:a"])     # the last named wins
    assert (got["p2"][1], got["p1"][1], got["p0"][1]) == (["env:a"], ["env:b"], ["env:c"])
    for name in ("Common", "Base", "Unused"):              # no board reaches them
        assert got[name] == ("excluded", [], PIO_NO_BOARD_REASON), name


def test_what_is_not_resolved_stays_and_is_named(tmp_path: Path) -> None:
    # #532: the environment, a cycle: entries stay as declared (#523), named
    from jochwacht_sbom.core import tree

    tree.reset_unreadable()
    ini = _write(tmp_path, "platformio.ini", """
[x]
extends = y
lib_deps = o/X@1
[y]
extends = x
[env:a]
extends = x
[env:b]
lib_deps = ${sysenv.LIBS}
  o/B@1
""")
    got = {d.name: (d.scope, d.conditions) for d in read_platformio_ini(ini)}
    # #523's reading for both: X stands in a base section, B in env:b only
    assert got == {"X": ("", []), "B": ("optional", ["env:b"])}
    [(_, why)] = tree.not_understood()
    assert why.startswith("lib_deps of 2 board(s) not resolved ([env:a]: extends cycle")
    assert why.endswith("their entries stay as declared")
    tree.reset_unreadable()


def test_a_missing_section_is_skipped_as_platformio(tmp_path: Path) -> None:
    # #532: PlatformIO skips an extends target that is not there (Marlin
    # znp_robin_nano35 extends mks_robin_nano_v1v2)
    ini = _write(tmp_path, "platformio.ini", "[env]\nlib_deps = o/E@1\n"
                 "[env:a]\nextends = gone\n[env:b]\nlib_deps = o/B@1\n")
    got = {d.name: (d.scope, d.conditions) for d in read_platformio_ini(ini)}
    assert got == {"E": ("optional", ["env:a"]), "B": ("optional", ["env:b"])}


def test_an_extra_configs_file_is_read_with_its_project(tmp_path: Path) -> None:
    # #532: meshtastic variants/*/platformio.ini, alone without their bases
    root = _write(tmp_path, "platformio.ini", "[platformio]\nextra_configs = v/*/platformio.ini\n"
                  "[base]\nlib_deps = o/Base@1\n")
    variant = _write(tmp_path / "v" / "x", "platformio.ini", "[env:x]\nextends = base\n"
                     "[env:y]\nlib_deps = o/Y@1\n")
    assert read_platformio_ini(variant, tmp_path) == []
    got = {d.name: d.conditions for d in read_platformio_ini(root, tmp_path)}
    assert got == {"Base": ["env:x"], "Y": ["env:y"]}


def test_a_fork_does_not_shadow_the_registry_package() -> None:
    # #519 identity in prefer_locked: Marlin's framework-arduinoststm32 from
    # the registry (a range) and from a fork's archive are two
    from jochwacht_sbom.sbom.scanner import prefer_locked

    deps = _pio_option("platform_packages", "framework-arduinoststm32@~4.20600.231001\n"
                       "framework-arduinoststm32@https://github.com/MarlinFirmware/"
                       "Arduino_Core_STM32/archive/stm-flash-drive-2.6.0.zip")
    assert len(prefer_locked(deps)) == 2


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


def test_owner_type_name_is_owner_name(tmp_path: Path) -> None:
    # #527 (d): PlatformIO 6's owner/library/name is the package owner/name
    ini = _write(tmp_path, "platformio.ini",
                 "[env:a]\nlib_deps = lewisxhe/library/XPowersLib@0.3.3\n"
                 "[env:b]\nlib_deps = lewisxhe/XPowersLib@0.3.3\n")
    [dep] = read_platformio_ini(ini)
    assert (dep.purl, dep.scope) == ("pkg:generic/lewisxhe/XPowersLib@0.3.3", "")


def test_a_bare_name_takes_its_owner_from_the_install_state_per_board(tmp_path: Path) -> None:
    # #527 (b), (c): .piopm as PlatformIO 6.2.0 writes it; a board without
    # one (a framework's own library) keeps the bare name with the reason
    ini = _write(tmp_path, "platformio.ini",
                 "[env:a]\nlib_deps = Servo\n[env:b]\nlib_deps = Servo\n"
                 "[env:c]\nlib_deps = arduino-libraries/Servo\n[env:d]\nlib_deps = Other\n")
    _write(tmp_path / ".pio" / "libdeps" / "a" / "Servo", ".piopm",
           '{"type": "library", "name": "Servo", "version": "1.3.0", "spec": {"owner": '
           '"arduino-libraries", "id": 883, "name": "Servo", "requirements": null, "uri": null}}')
    got = {d.purl: (d.conditions, d.properties) for d in read_platformio_ini(ini)}
    assert got["pkg:generic/arduino-libraries/Servo"] == (
        ["env:a", "env:c"], {"registry-owner-from": ".pio/libdeps (.piopm)"})
    assert got["pkg:generic/Servo"] == (["env:b"], {
        "not-resolved-reason": PIO_BARE_REASON + "; may be arduino-libraries/Servo"})
    assert got["pkg:generic/Other"][1] == {"not-resolved-reason": PIO_BARE_REASON}


# -- #542: no build environment -----------------------------------------------

def test_without_a_board_everything_declared_is_excluded(tmp_path: Path) -> None:
    from jochwacht_sbom.sbom.firmware_managers import PIO_NO_BOARD_REASON, read_platformio_ini

    ini = tmp_path / "platformio.ini"
    ini.write_text("[libraries]\njson = bblanchon/ArduinoJson @ 7.0.4\n\n"
                   "[env]\nlib_deps =\n  ${libraries.json}\n  knolleary/PubSubClient @ 2.8\n",
                   encoding="utf-8")
    deps = read_platformio_ini(ini)
    assert sorted(d.name for d in deps) == ["ArduinoJson", "PubSubClient"]
    assert {(d.scope, d.scope_reason) for d in deps} == {("excluded", PIO_NO_BOARD_REASON)}


def test_an_extra_configs_pattern_without_a_file_is_named(tmp_path: Path) -> None:
    # with a board: named, never "not understood"; the boards resolve as
    # PlatformIO resolves them without that file (WLED's override file)
    from jochwacht_sbom.core import tree
    from jochwacht_sbom.sbom.firmware_managers import read_platformio_ini

    tree.reset_unreadable()
    ini = tmp_path / "platformio.ini"
    ini.write_text("[platformio]\nextra_configs = boards/*.ini\n\n"
                   "[base]\nlib_deps = o/X @ 1.0.0\n"
                   "[env:uno]\nextends = base\n", encoding="utf-8")
    deps = read_platformio_ini(ini)
    assert [(d.name, d.scope) for d in deps] == [("X", "")]
    assert tree.pio_extra_missing() == [(ini, "boards/*.ini")]
    assert tree.not_understood() == []
    tree.reset_unreadable()


def test_without_a_board_the_missing_file_makes_the_bill_incomplete(tmp_path: Path) -> None:
    from jochwacht_sbom.core import tree
    from jochwacht_sbom.sbom.firmware_managers import read_platformio_ini

    tree.reset_unreadable()
    ini = tmp_path / "platformio.ini"
    ini.write_text("[platformio]\nextra_configs = environments.ini\n\n"
                   "[env]\nlib_deps = o/X @ 1.0.0\n", encoding="utf-8")
    read_platformio_ini(ini)
    [(_, why)] = tree.not_understood()
    assert why == "extra_configs environments.ini: no file found, not read; no build environment"
    tree.reset_unreadable()
