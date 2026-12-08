The same configuration as ../libwebsockets_5154ecd/build, with the Ninja
generator (`cmake -G Ninja -S . -B b`, cmake 3.28.3, 08.12.2026). Of the
5.6 MB build.ninja only the one line the reader uses is kept, unchanged
but for the folder it was configured in (/home/build/src/libwebsockets):
`build build.ninja: RERUN_CMAKE | <the CMake files the build read>` (#703).
