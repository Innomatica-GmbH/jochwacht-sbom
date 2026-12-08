The meson-info of a second real configured build of HarfBuzz 65d87e6 (the
sources are tests/fixtures/harfbuzz_65d87e6), unchanged:
`meson setup build --force-fallback-for=zlib`, meson 1.3.2 on Ubuntu 24.04,
08.12.2026. Meson fetched the zlib wrap and built zlib 1.3.2 as a
subproject: intro-dependencies.json names it only as an internal entry,
intro-projectinfo.json as the subproject zlib 1.3.2 (#701).
