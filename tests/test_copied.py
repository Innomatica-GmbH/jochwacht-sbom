"""#476: the version forms of sbom/data/copied_libraries.yaml beyond the real
cases of story 476. The lines are those of the releases the list names
(measurement 05.12.2026)."""

from __future__ import annotations

from pathlib import Path

from jochwacht_sbom.sbom import copied


def _lib(name: str) -> copied.Library:
    return next(lib for lib in copied.libraries() if lib.name == name)


def _write(root: Path, rel: str, text: str) -> None:
    (root / rel).parent.mkdir(parents=True, exist_ok=True)
    (root / rel).write_text(text, encoding="utf-8")


def test_every_library_names_purl_detection_version_and_deviations() -> None:
    names = [lib.name for lib in copied.libraries()]
    assert names == ["cJSON", "sqlite", "mbedTLS", "lwIP", "paho.mqtt.c",
                     "paho.mqtt.embedded-c"]
    for lib in copied.libraries():
        assert lib.purl.startswith("pkg:generic/") and lib.detect and lib.version
        assert lib.deviations


def test_paho_before_1_3_2_from_cmake(tmp_path: Path) -> None:
    # v1.3.1 CMakeLists.txt:29-31
    _write(tmp_path, "src/MQTTAsync.c", "")
    _write(tmp_path, "CMakeLists.txt", "\n" * 28 + 'SET(PAHO_VERSION_MAJOR 1)\n'
           'SET(PAHO_VERSION_MINOR 3)\nSET(PAHO_VERSION_PATCH 1)\n')
    assert copied.match(tmp_path) == _lib("paho.mqtt.c")
    assert copied.read_version(tmp_path, _lib("paho.mqtt.c")) == \
        ("1.3.1", "CMakeLists.txt:29-31", "")


def test_lwip_release_candidate_and_development(tmp_path: Path) -> None:
    init = ("#define LWIP_VERSION_MAJOR      2\n#define LWIP_VERSION_MINOR      0\n"
            "#define LWIP_VERSION_REVISION   0\n#define LWIP_VERSION_RC         {rc}\n")
    _write(tmp_path, "src/include/lwip/init.h", init.format(rc="2U"))
    assert copied.read_version(tmp_path, _lib("lwIP"))[0] == "2.0.0rc2"
    _write(tmp_path, "src/include/lwip/init.h", init.format(rc="LWIP_RC_RELEASE"))
    assert copied.read_version(tmp_path, _lib("lwIP")) == \
        ("2.0.0", "src/include/lwip/init.h:1-4", "")
    _write(tmp_path, "src/include/lwip/init.h", init.format(rc="0U"))
    version, _where, note = copied.read_version(tmp_path, _lib("lwIP"))
    assert version == "2.0.0" and note == "the file marks it a development state (RC 0)"


def test_mbedtls_3_from_build_info_and_1_3_from_polarssl(tmp_path: Path) -> None:
    _write(tmp_path, "include/mbedtls/build_info.h",
           '#define MBEDTLS_VERSION_STRING         "3.6.2"\n')
    assert copied.read_version(tmp_path, _lib("mbedTLS"))[:2] == \
        ("3.6.2", "include/mbedtls/build_info.h:1")
    other = tmp_path / "old"
    _write(other, "include/polarssl/version.h",
           '#define POLARSSL_VERSION_STRING         "1.3.22"\n')
    assert copied.read_version(other, _lib("mbedTLS"))[0] == "1.3.22"


def test_a_macro_that_is_no_number_gives_no_version(tmp_path: Path) -> None:
    _write(tmp_path, "cJSON.h", "#define CJSON_VERSION_MAJOR X\n#define CJSON_VERSION_MINOR 7\n"
           "#define CJSON_VERSION_PATCH 8\n")
    assert copied.read_version(tmp_path, _lib("cJSON")) == ("", "", "")


def test_the_origin_names_header_or_file() -> None:
    assert copied.origin("cJSON.h:82-84", "lib/cJSON") == "from header lib/cJSON/cJSON.h:82-84"
    assert copied.origin("library.properties:2", ".") == "from file library.properties:2"
