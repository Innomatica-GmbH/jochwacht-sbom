# Source

1technophile/OpenMQTTGateway at 68b4d60, https://github.com/1technophile/OpenMQTTGateway
Licence: GPL-3.0 (LICENSE.txt, copied unchanged).

Only the root `platformio.ini`, unchanged: its `extra_configs =
environments.ini` (every `[env:…]`) is deliberately left out. #542: such a
partial copy has no build environment; the run said "no third-party
packages are declared … plausible", the five libraries its `[env]` and
`[com-*]` name through `${libraries.*}` vanished, and the missing
extra_configs file was not named.
