Real files of raspberrypi/pico-sdk 2.1.1 (bddd20f, 2025-02-18), BSD-3-Clause
(LICENSE.TXT). Submodules lib/lwip 0a0452b (lwIP 2.2.0), lib/mbedtls 5a764e5
(mbedTLS 2.28.8), not checked out here.
tools/CMakeLists.txt:123 find_package(picotool …); tools/Findpicotool.cmake:38-40
FetchContent_Populate(picotool … GIT_TAG develop); tools/Findpioasm.cmake:24
ExternalProject_Add(${pioasmBuild_TARGET} … SOURCE_DIR …); docs/CMakeLists.txt:28-30
ExternalProject_Add(doc-pico-examples … GIT_TAG master). #470/#471/#474.
