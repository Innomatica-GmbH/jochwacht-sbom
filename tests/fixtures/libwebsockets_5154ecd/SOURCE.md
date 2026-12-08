CMake files of libwebsockets, unchanged, from
https://github.com/warmcat/libwebsockets at commit 5154ecd, under its licence
(LICENSE): the top CMakeLists.txt with CMakeLists-implied-options.txt and
cmake/*.cmake, lib/tls/CMakeLists.txt (OpenSSL), lib/tls/gnutls,
lib/tls/mbedtls, lib/event-libs/libevent, plugin-standalone and
contrib/mcufont/encoder (their CMakeLists.txt).

build/ is a real configured build of the whole tree, written 08.12.2026 by
cmake 3.28.3 on Ubuntu 24.04 (`cmake -S . -B build`, Unix Makefiles):
CMakeCache.txt, CMakeFiles/Makefile.cmake (the CMake files the build read,
CMAKE_MAKEFILE_DEPENDS) and CMakeFiles/3.28.3/CMakeSystem.cmake. Changed
only by replacing three strings: the folder it was configured in became
/home/build/src/libwebsockets (a folder that does not exist: the reader
places the paths onto the scanned folder), the home folder in
LWS_OTA_PUBLIC_JWK_FILE became /home/build, and SITE became build-host.
The build read lib/tls/CMakeLists.txt, not lib/event-libs/libevent,
lib/tls/mbedtls, plugin-standalone or contrib/mcufont/encoder (#703).
