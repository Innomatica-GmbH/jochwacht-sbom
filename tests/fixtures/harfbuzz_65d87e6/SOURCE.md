The Meson files of HarfBuzz, unchanged, from https://github.com/harfbuzz/harfbuzz
at commit 65d87e6 (08.12.2026), under its licence (COPYING): every
meson.build and meson.options outside subprojects/, the wraps in
subprojects/*.wrap, and the top CMakeLists.txt (HarfBuzz builds with CMake
too).

build/meson-info/ holds three files of a real configured build of that tree,
unchanged: `meson setup build --wrap-mode=nodownload`, meson 1.3.2 on
Ubuntu 24.04, 08.12.2026 (intro-dependencies.json, intro-projectinfo.json,
meson-info.json; their paths name the folder it was configured in), and
build/meson-private/cmake_glew/CMakeCache.txt, the cache of the CMake probe
Meson ran to look for glew: no configured CMake build of the project. The
build found freetype2 26.1.20, glib-2.0 2.80.0, cairo 1.18.0, libpng 1.6.43,
zlib 1.3 and others; it did not find chafa, glew, glfw3, graphite2, iwasm
(#701).
