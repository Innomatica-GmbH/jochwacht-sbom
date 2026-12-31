# After the build: the build folder

Run after the build, the tool reads what the build states. A version a
configured CMake build resolved names where it came from:
`jochwacht:evidence:version`, file and entry
(`build/CMakeCache.txt: _OPENSSL_VERSION`). A component your sources name
but your build switched off (paho.mqtt.c built with OpenSSL: LibreSSL) is
listed as excluded, "not in the build", with `jochwacht:not-in-build`; it is
no gap. A configured **Meson** build (`meson-info/`) decides the same way:
a dependency it found carries the version it found
(`build/meson-info/intro-dependencies.json: freetype2`), one it did not
find is "not in the build". A configured CMake build also names the CMake
files it read (`CMakeFiles/Makefile.cmake`, or `build.ninja`): what a file
it did not read declares is "not in the build" too, and so is a
`find_library` the cache records as `…-NOTFOUND`. A **cross build**
(`CMAKE_CROSSCOMPILING` in `CMakeFiles/<version>/CMakeSystem.cmake`) takes
no version from the machine the tool runs on: what pkg-config or the
packages of this machine say is not what the target links. **Without a
build folder** (no CMake cache, no configured Meson build, no `config.log`)
the tool takes no version from this machine either: what is installed there
is not your product's, and the component keeps "version missing". A **vcpkg**
build (manifest mode, `vcpkg_installed/` in the build folder, or beside
`vcpkg.json` after `vcpkg install`) decides its ports: each carries the
version vcpkg installed, with `jochwacht:evidence:version`
(`build/vcpkg_installed/vcpkg/status: openssl 3.5.10`), its port version
and the licence of the port's `vcpkg.spdx.json`; a port vcpkg did not
install for your triplet (`"platform": "windows"` on Linux) is "not in the
build". A library CMake found in vcpkg's install is that port, one row. A
port your CMake files use only in tests is excluded. A completed
**configure** run (`config.log` of GNU Autoconf, `configure: exit 0`) says
what configure found: found is in the build, with the version
`pkg-config --modversion` gives for the search path the run had
(`PKG_CONFIG_PATH`, `PKG_CONFIG_LIBDIR`), `jochwacht:evidence:version`
`build/config.log: openssl (pkg-config --modversion)`; not found is "not in
the build". The version is asked only on the machine the run was made on,
only of the `pkg-config` on your PATH (a tool the log names is never run),
and in a cross build only with `PKG_CONFIG_LIBDIR`, your sysroot; a run of
another machine or a cross build also stops the tool from taking versions
of this machine's packages. A **Zephyr** build (`west build`, also with
sysbuild and mcuboot) decides what is in the image. The
`compile_commands.json` of each image names every source compiled and
every include folder; every Zephyr build folder found counts. A west project
the images compiled no source and no include folder of is "not in the
build". A west project or git submodule not
fetched is no entry at all. The package files of the tools, tests and docs
inside the west workspace (pip, Cargo, npm, Go) are "not in the build" too;
those of a project beside the workspace stay its own. A west project that
states itself in `zephyr/module.yml` (`security: external-references`, as
`west spdx` reads it) carries that version, CPE and purl
(`tf-psa-crypto 1.1.1`,
`cpe:2.3:a:trustedfirmware:tf-psa-crypto:1.1.1:*:*:*:*:*:*:*`),
with the commit west pinned as `jochwacht:git-commit`; the others carry the
commit. Zephyr itself is an entry with the kernel version the image was
built from (`build/<app>/zephyr/include/generated/zephyr/version.h`) and
`cpe:2.3:o:zephyrproject:zephyr:4.5.0:*:*:*:*:*:*:*`; built from the release tag
(`BUILD_VERSION v4.5.0`) its purl is
`pkg:github/zephyrproject-rtos/zephyr@v4.5.0`, otherwise
`pkg:generic/zephyr@4.5.0`. A build that does not state what it compiled (an
image of `domains.yaml` without its build folder, `compile_commands.json`
unreadable or naming nothing of the workspace, builds of several west
workspaces) is not guessed from: the bill lists the workspace, and the run
says why. Without a build folder the
run says that it read the west workspace, not the image. Every build
folder inside the scanned folder is read; one elsewhere you name with
`--build-dir` (its path never enters the bill):

```bash
jochwacht-sbom . --build-dir ../out/build
```

Without a build folder the bill is the same as before.

What the build folder adds, measured with this version on the real
excerpts of two projects in tests/fixtures (their build files and build
folder), the same sources once without and once with the build folder
(tests/stories/test_story_705.py). Not counted: versions the tool reads from
the packages installed on the machine it runs on, which differ from machine
to machine. On the full mosquitto tree, after the build: 14 in the product,
4 without a version, 8 stated, 4 not in the build.

| Project | Build | Without the build folder | After the build |
|---|---|---|---|
| mosquitto 6e68a2b | CMake, vcpkg | 16 components in the product, 16 without a version | 11 in the product, 4 without a version; 8 versions with the build's evidence; 4 not in the build |
| openvpn 7812694 | configure | 13 in the product, 13 without a version | 13 in the product, 11 without a version; 2 versions with the build's evidence; 1 not in the build |

So in CI, run the tool after the build, in the same workspace. Examples,
each checked on the build of mosquitto: [GitHub Actions](ci/github-actions.yml),
[GitLab CI](ci/gitlab-ci.yml), [Jenkins](ci/Jenkinsfile).
