# What it reads

- dependencies from lockfiles and build files: Conan, vcpkg, CMake, Make
  (`Makefile`, `makefile`, `GNUmakefile`: the names GNU make reads), Cargo,
  npm/yarn/pnpm, Python incl. uv, Go, Maven/Gradle, PHP (`composer.lock`),
  Meson, Alire, .NET/NuGet
  (`packages.lock.json`, `<PackageReference>` in project files with their
  MSBuild imports and central versions,
  `packages.config`) and more,
- **Zephyr workspaces**: the `west.yml` module manifest — every module
  with its pinned revision; after `west build`, only what the image
  compiled (see ["After the build"](build-folder.md)),
- **ESP-IDF, PlatformIO and Arduino**: `idf_component.yml` and the
  component manager's `dependencies.lock` (where it exists, it wins over the
  manifests in its folder and below), `lib_deps` in `platformio.ini` and in the files its
  `extra_configs` adds (inside its folder; Marlin's `[features]` and
  `custom_marlin.*`, which a build script picks from, are named, not read),
  `dependencies` in `library.json`, `depends=` in `library.properties`. A
  version without an operator (`lvgl/lvgl: "9.2.2"`, `fastled/FastLED @
  3.5.0`) is the version; a range (`^0.4.91`) stays a declared range, the
  version unresolved. Neither registry has a purl type:
  `pkg:generic/<namespace>/<name>@<version>` (`pkg:generic/lvgl/lvgl@9.2.2`),
  an Arduino library `pkg:generic/<name>`, a GitHub source
  `pkg:github/<owner>/<repo>@<ref>` — also a GitHub or GitLab archive
  (`…/archive/refs/tags/2.0.6.zip`, a release download): the repository at
  that ref, never the file name; another host's archive keeps its URL as
  `download_url`. A PlatformIO component is its purl: a fork, an archive
  and the registry package of one name and version are two components.
  The PlatformIO `platform` is a component with
  `jochwacht:platform` "platformio"; the framework it brings stands in its
  `platform.json`, which is not read (`jochwacht:not-resolved-reason`).
  `platform_packages`: a `framework-*` ships, a `toolchain-*` or `tool-*`
  is excluded (a tool to build with).
  What stands only in `[env:<board>]` sections of a project with several
  boards is built for those boards only: optional, one
  `jochwacht:condition` `env:<board>` per board, none left out; what every board builds stays.
  Which board builds what is resolved as PlatformIO does: `extends`
  (the last named first), `[env]`, `${section.option}` and `${this.…}`,
  within `platformio.ini` and its `extra_configs`, nothing run; what no
  board reaches is excluded ("platformio: used by no build environment"). A
  `platformio.ini` without any `[env:…]` builds nothing: all it declares is
  excluded so. An `extra_configs` pattern that matches no file (a local
  `platformio_override.ini`) is named in the run; PlatformIO reads none
  either, so the boards resolve as it resolves them. `${sysenv.…}` and a cycle are
  not resolved: those entries stay as declared, and the run names it. A
  file that is the `extra_configs` of a `platformio.ini` above it is read
  with that one. A registry package and a fork's archive of the same name
  are two components. A registry library named without its owner
  (`Servo`) is never matched by name alone: PlatformIO takes a
  framework's library of that name first. It becomes `owner/name` only in
  the boards whose install state says so (`.pio/libdeps/<env>/<lib>/.piopm`,
  `jochwacht:registry-owner-from`); elsewhere it stays with the reason and
  the `owner/name` of the project it may be. `owner/library/name` is
  `owner/name`.
  `idf` itself is the component `esp-idf`
  with the property `jochwacht:platform`. A manifest entry used for some
  targets only (`rules`, `matches`: `if: target in [esp32p4]`) or with
  `require: "no"` is optional, its condition as `jochwacht:condition`; an ESP revision (`0.1.0~2`) is
  `0.1.0` with `jochwacht:idf-component-revision` 2; the lock's
  `component_hash` (a hash over the component's files, no checksum of a
  file) is `jochwacht:idf-component-hash`, the component counts as
  without a checksum,
- **git submodules**: each submodule of `.gitmodules` is a component with
  the commit the project's git index pins (`jochwacht:git-commit`), its
  version the release tag on that commit where the submodule's git has one;
  nothing is asked of a remote. A submodule below test, example or docs
  material is excluded like any file there (`jochwacht:excluded-folder`);
  one below `.github` is the repository's CI configuration, excluded with
  that reason; vcpkg as a submodule (`github.com/microsoft/vcpkg`, also as
  a URL relative to the project's own remote) is a tool to build with,
  excluded by its repository, never by its folder name,
- **copied libraries**: cJSON, sqlite (amalgamation), mbedTLS, lwIP,
  paho.mqtt.c and paho.mqtt.embedded-c copied into the tree (also inside
  `vendor/`) are components with the version their own files state, and
  where (`jochwacht:version-source`, e.g. "from header cJSON/cJSON.h:82-84").
  The list with the version places and the releases whose files state
  another version is `src/jochwacht_sbom/sbom/data/copied_libraries.yaml`.
  That version is the file's; the release may differ, and the run says so.
  A checked-out git submodule of the list without a release tag on its
  commit takes its version from its files the same way; the commit stays
  `jochwacht:git-commit`,
- **Yocto and Buildroot BUILDS**: run the tool in your build
  directory. Yocto: it reads `deploy/images/**/*.manifest` (what is
  actually in your image). Buildroot: in the folder with Buildroot's
  `.config` (the Buildroot tree, or the `O=` output folder) it runs
  `make show-info` itself after a plain `make` and reads every package of
  the configuration with its version, kernel and C library included (a
  few seconds, no network); a `legal-info/buildroot.cdx.json` from
  `make show-info | utils/generate-cyclonedx` is read first, and
  `legal-info/manifest.csv` (`make legal-info`) last. `--no-make` keeps
  `make` out: it executes the build's makefiles, so use it for build
  folders you did not create. The build's own folders (`output/build`
  with the unpacked package sources) are not read as your project. A list
  without the Linux kernel or the C library ends with "Bill incomplete".
  The recipe source tree only says what *could* be built, so the build
  is what counts. The purl of a Yocto package names the recipe it was built from,
  read from the build's pkgdata: `libz1` is `pkg:yocto/zlib@1.2.11`.
  Without pkgdata, or for a package pkgdata does not name, there is no
  purl; the run counts those packages with the reason. The purl names the
  release the build states, as the service's ecosystems do:
  `pkg:yocto/zlib@1.2.11?distro=yocto-4.0` (the image's testdata.json:
  Poky's `DISTRO_VERSION`, else oe-core's `LAYERSERIES_CORENAMES`),
  `pkg:buildroot/busybox@1.37.0?distro=buildroot-2025.08` (the head of the
  `.config`, `# Buildroot 2025.08.2 Configuration`). A build that states no
  release, one with two releases, or a Buildroot development version: no
  distro, and the run says so,
- **Yocto layers, Buildroot external trees, OpenWrt packages, declared**:
  without build output their own recipes and packages are named
  with scope `optional` and the `jochwacht:not-resolved-reason` that the
  build decides what the image holds; use the build system's SBOM (Yocto
  `INHERIT += "create-spdx"`, Buildroot `make show-info |
  utils/generate-cyclonedx`, OpenWrt `CONFIG_JSON_CYCLONEDX_SBOM`). Name
  and version come from literals only: `<PN>_<PV>.bb` or a literal `PV =`,
  `<PKG>_VERSION`, `PKG_NAME`/`PKG_VERSION`; a value with a variable is no
  version, nothing is resolved or run. An image recipe and a package group
  are no component; a Buildroot package with `SITE_METHOD = local` is the
  project's own source. A defconfig that sets `BR2_PACKAGE_<NAME>=y` is
  its `jochwacht:condition` (`defconfig <name>`, one each). An OpenWrt git source's
  `PKG_SOURCE_VERSION` is its `jochwacht:git-commit`. A `.bbappend`
  is named as `yocto-bbappend` in "no reader for". The build output, when
  it is there, replaces a recipe of the same name,
- **unpacked Debian and Alpine images**: run the tool in the image's
  root (for a container: `docker export <container> | tar -x -C rootfs`).
  It reads the installed packages of `var/lib/dpkg/status` resp.
  `lib/apk/db/installed`, each with its release and source package, for
  example `pkg:deb/debian/bsdutils@1:2.38.1-5+deb12u3?arch=amd64&distro=debian-12&upstream=util-linux`;
  from apk also the licence it states. The release comes from
  the image's `etc/os-release`, never from your machine; links in the image
  are followed inside it, never out. An image that names no release is named
  in the last line: its packages cannot be checked,
- names and versions of FPGA IP cores
  (AMD/Xilinx Vivado `.hwh`/`.xci`, Microchip Libero Tcl/`.cxf`,
  Intel/Altera Quartus `*_hw.tcl`),
- your own declarations in `jochwacht-deps.yaml` (supplier, license, purl,
  CPE).

Build outputs (`dist/`, `build/`, `node_modules/`, …) and hidden
directories are never scanned. Project-specific excludes go into a
committed `.jochwachtignore` at the project root — one glob pattern per
line, `#` comments. The collector reads 32 folder levels below the
scanned folder. A folder deeper than that is not read; it is named in
the last line ("Bill incomplete") and in the bill as a
`jochwacht:incomplete` property of `metadata`, with its path. That
property stays in the local bill and is not sent.

**Quality rules**: component identity is (name, version,
ecosystem), for PlatformIO the purl — nested second versions of one package are kept as own rows
(the older nested version is often the vulnerable one); build tools and
system libraries named in build scripts (CMake, Make, Meson, Autotools:
`Doxygen`, `-lanl`, `find_package(Git)`, …) are dropped via a curated
skip list of 954 names — your own `jochwacht-deps.yaml`
declarations are never skipped; `*` and guessed versions are never
reported — a missing version is shown as honestly missing. If no
supported build system is found, no SBOM is written and the tool tells
you exactly what it looks for and where.

This collector is open source so that you can verify that nothing leaves
your machine.
