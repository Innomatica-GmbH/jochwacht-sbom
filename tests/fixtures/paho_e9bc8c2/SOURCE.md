The CMake files of Eclipse Paho MQTT C, unchanged, from
https://github.com/eclipse-paho/paho.mqtt.c at commit e9bc8c2, under its
licences (LICENSE, epl-v20, edl-v10): the top CMakeLists.txt (the options
PAHO_WITH_SSL and PAHO_WITH_LIBRESSL), src/CMakeLists.txt (find_package of
LibreSSL or OpenSSL) and cmake/modules/FindLibreSSL.cmake.

build/CMakeCache.txt is a real configured build of that tree, written
08.12.2026 by cmake 3.28.3 on Ubuntu 24.04 with OpenSSL 3.0.13
(`cmake -S . -B build -DPAHO_WITH_SSL=TRUE -DPAHO_BUILD_SAMPLES=FALSE`),
unchanged; its paths name the folder it was configured in. The build takes
OpenSSL (the cache states 3.0.13) and not LibreSSL (#700).
