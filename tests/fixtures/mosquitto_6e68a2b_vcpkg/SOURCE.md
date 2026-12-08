# mosquitto 6e68a2b, built with vcpkg (Gitea #702, S4)

Real files of a real build, 08.12.2026:

- Sources: eclipse-mosquitto/mosquitto at 6e68a2bd405bd8c87313e865ada9c954ded7ca32
  (2026-12-04, "Add build/test helper scripts"): `vcpkg.json`, every
  `CMakeLists.txt` and `cmake/*.cmake`, unchanged. The C sources and the
  Python test requirements are left out.
- Build: vcpkg c424a39c32 (2026-12-08, tool 2026-11-30), manifest mode,
  `cmake -S . -B build -G Ninja -DCMAKE_TOOLCHAIN_FILE=<vcpkg>/scripts/buildsystems/vcpkg.cmake
  -DCMAKE_BUILD_TYPE=Release -DWITH_DOCS=OFF` (cmake 3.28.3, gcc 13.3.0,
  x64-linux), then `cmake --build build` (761 of 761 steps). vcpkg installed
  argon2 20190702#1, cjson 1.7.19, cunit 2.1.3#8, gtest 1.18.0, libmicrohttpd
  1.0.5, openssl 3.5.10, pthreads 3.0.0#14, sqlite3 3.54.1 (with json1) and
  its own build scripts; dlfcn-win32 (`"platform": "windows"`) not.
  libmicrohttpd needed autoconf-archive 2024.10.16 (GNU, signature checked),
  installed in a local prefix.
- From the build folder: `build/CMakeCache.txt`,
  `build/vcpkg_installed/vcpkg/status`, `manifest-info.json`, `info/*.list`
  and `build/vcpkg_installed/x64-linux/share/*/vcpkg.spdx.json`, unchanged
  except for one point: in `CMakeCache.txt` the two lines naming the vcpkg
  checkout (`CMAKE_TOOLCHAIN_FILE`, `Z_VCPKG_ROOT_DIR`) say `/opt/vcpkg`
  instead of the home folder of the build machine. No reader uses them.
  `build.ninja` (1.4 MB), the libraries and headers are left out.

sha256 of the originals: vcpkg.json 311d5d33…, status 9c40a134…,
CMakeCache.txt (before the two lines) 81874d11….
