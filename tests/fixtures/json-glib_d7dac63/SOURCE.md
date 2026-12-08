The Meson files of json-glib, unchanged, from https://github.com/GNOME/json-glib
at commit d7dac63 (08.12.2026), under its licence (COPYING): every
meson.build and meson.options outside subprojects/ and the wraps in
subprojects/*.wrap.

build/meson-info/ holds three files of a real configured build of that tree,
unchanged: `meson setup build --wrap-mode=nodownload`, meson 1.3.2 on
Ubuntu 24.04, 08.12.2026. The build found gio-2.0, glib-2.0 2.80.0 and
gobject-introspection-1.0 1.80.1 (#701).
