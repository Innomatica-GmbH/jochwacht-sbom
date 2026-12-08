cmake/abseil-cpp.cmake, cmake/conformance.cmake and cmake/dependencies.cmake
of Protocol Buffers, unchanged, from https://github.com/protocolbuffers/protobuf
at commit d303348ef6fe57836c1bd66625d231ffb4b8adfe (2026-12-07), under
protobuf's licence (LICENSE, BSD-3-Clause). The fetches name their tag
through a variable (GIT_TAG "${abseil-cpp-version}") that dependencies.cmake
sets once to a literal (#698).
