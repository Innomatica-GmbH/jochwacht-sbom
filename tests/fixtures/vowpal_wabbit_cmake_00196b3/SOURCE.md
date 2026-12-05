Real files of VowpalWabbit/vowpal_wabbit 00196b3: `cmake/VowpalWabbitUtils.cmake`
and `LICENSE` (BSD-3-Clause), unchanged. The module fetches googletest
1.16.0 (FetchContent_Declare, URL …/archive/refs/tags/v1.16.0.zip) inside
the function that builds the test executables. #541: it stood as required;
decided by the coordination 05.12.2026, a fetch from a *.cmake module is
optional with "fetched in a CMake module; test-only use not determined",
no name list.
