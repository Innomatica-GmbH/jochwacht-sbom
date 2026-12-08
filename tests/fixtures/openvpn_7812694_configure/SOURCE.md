# openvpn 7812694, configured with Autoconf (Gitea #704, S6)

Real files of a real configure run, 08.12.2026:

- Sources: OpenVPN/openvpn at 7812694d3b53dd0cd7e601682e75b0b53decc551
  (2026-12-08, "openvpnserv: let workers clean up when stopping on error"):
  every tracked `configure.ac`, `CMakeLists.txt`, `Makefile.am` and
  `contrib/vcpkg-*`, unchanged. The C sources and the generated `configure`
  (from `autoreconf -fi`, 2.71) are left out.
- Run: `autoreconf -fi`, then in `build/`:
  `PKG_CONFIG_PATH=<capng>/usr/lib/x86_64-linux-gnu/pkgconfig CPPFLAGS=-I<capng>/usr/include
  LDFLAGS=-L<capng>/usr/lib/x86_64-linux-gnu ../configure --disable-lzo --disable-lz4
  --disable-plugin-auth-pam --disable-dco` on Ubuntu 24.04 (gcc 13.3.0,
  pkg-config 1.8.1, x86_64), `configure: exit 0`. `<capng>` is a folder
  holding Ubuntu's libcap-ng-dev and libcap-ng0 0.8.4-2build2 (fetched with
  `apt-get download`, unpacked with `dpkg-deb -x`), laid out as a sysroot:
  libcap-ng is required on Linux and was not installed. OpenSSL 3.0.13 is the
  machine's (libssl-dev).
- `build/config.log` unchanged except for two replacements: the home folder
  of the build machine is `/home/builder` (157 lines: PATH, the capng folder)
  and the machine's name is `build-host`. sha256 of the original:
  f538aba0b3412ec0a377293e464bdc2347ee19c02af68c13844ed28624c151e5.

What the log says: libcap-ng and openssl (>= 1.1.1) found, lzo2 and cmocka
not; `AC_CHECK_LIB` lzo2/lzo not found.
