A real cross build of libwebsockets 5154ecd (see
../libwebsockets_5154ecd/SOURCE.md for the sources), written 08.12.2026 by
cmake 3.28.3 on Ubuntu 24.04 with the Ubuntu aarch64 cross compiler
(gcc 13.3.0): `cmake -S . -B build-arm -DCMAKE_TOOLCHAIN_FILE=../aarch64.cmake
-DLWS_WITH_SSL=OFF`; aarch64.cmake here is that toolchain file (no sysroot
of the target was installed besides /usr/aarch64-linux-gnu).

build-arm/ holds CMakeCache.txt, CMakeFiles/Makefile.cmake and
CMakeFiles/3.28.3/CMakeSystem.cmake (`set(CMAKE_CROSSCOMPILING "TRUE")`),
with the same three replacements as the native build: the folders became
/home/build/src/..., SITE became build-host. Tests put build-arm/ next to
the sources of ../libwebsockets_5154ecd (#703: nothing of the machine the
tool runs on describes a cross build).
