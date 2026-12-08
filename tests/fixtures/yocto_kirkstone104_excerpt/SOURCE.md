An excerpt of a real Yocto build: poky kirkstone 4.0.35, core-image-minimal
for qemux86-64, built 13.11.2026 (the build "kirkstone-104", source of test
SBOM 15). Its TMPDIR is tmp/ here, as the image's testdata.json states.

- `tmp/deploy/images/qemux86-64/*.rootfs.manifest`: unchanged, with the
  link bitbake writes beside it.
- `*.testdata.json`: the keys the reader uses, with the build's values; the
  rest of the 196 KB file (the full bitbake environment) is left out.
- `tmp/pkgdata/qemux86-64/runtime/`: the pkgdata files of the 30 packages
  the manifest names, with their `.packaged` markers, unchanged. A file is
  named after the package before renaming: `zlib` holds
  `PKG:zlib: libz1`, which is how the installed `libz1` names its recipe
  zlib (#403).
