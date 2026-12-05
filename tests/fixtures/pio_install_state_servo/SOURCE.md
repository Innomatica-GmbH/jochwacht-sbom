# Source

Written by PlatformIO 6.2.0 itself (05.12.2026): `pio pkg install` in a
project with `[env:bare] lib_deps = Servo` and `[env:owned] lib_deps =
arduino-libraries/Servo`. Copied: the two `.pio/libdeps/<env>/Servo/.piopm`
files PlatformIO wrote, unchanged (metadata only, no library code). For
the bare name PlatformIO warned of other owners (vovagorodok/Servo,
mbed-simon/Servo …) and recorded the one it installed:
`"spec": {"owner": "arduino-libraries", …}`.

platformio.ini adds `[env:framework] lib_deps = Servo` without an install
state (as Marlin's LPC boards, which take the framework's Servo): there
the bare name stays bare. Used by story 527 (#527).
