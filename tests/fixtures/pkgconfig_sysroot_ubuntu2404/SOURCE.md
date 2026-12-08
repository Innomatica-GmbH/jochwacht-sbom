# pkg-config files of Ubuntu 24.04 (Gitea #704, S6)

Real `.pc` files, unchanged, laid out as in a sysroot
(`usr/lib/x86_64-linux-gnu/pkgconfig/`):

- `libcap-ng.pc` (Version 0.8.4) from Ubuntu's libcap-ng-dev 0.8.4-2build2
  (noble, amd64), the package openvpn's configure found in its sysroot folder
  (`openvpn_7812694_configure/SOURCE.md`).
- `openssl.pc`, `libssl.pc`, `libcrypto.pc` (Version 3.0.13) from libssl-dev
  of the machine that configure ran on (`dpkg -S`: libssl-dev:amd64).

The tests place the recorded search path of that run onto this folder, so
`pkg-config --modversion` answers the same on every machine.
