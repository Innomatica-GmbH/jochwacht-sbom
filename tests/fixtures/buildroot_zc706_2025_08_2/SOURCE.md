Real files of infra's Buildroot build for the Xilinx ZC706 board, Buildroot
2025.08.2, in-tree (archive jochwacht-eval/buildroot-zc706-2025.08.2-3.tar.zst,
sha256 176708d305f43debe039d65ab5699965394b084752cc3f97652e593b9277ea7a,
verified 07.12.2026). Files written by Buildroot (GPL-2.0-or-later tooling),
byte for byte:

- `.config` and `output/legal-info/buildroot.config` (the configuration; its
  head names "Buildroot 2025.08.2", BR2_VERSION);
- `output/legal-info/manifest.csv` (`make legal-info`, 24 target packages);
- `output/legal-info/buildroot.cdx.json`: the output of Buildroot's
  `utils/generate-cyclonedx` of this build (68 components, no purl, 45 CPEs).
  In the archive it lies as `sbom.cdx.json` beside `.config`; here it lies
  where the suite and the collector read it (`sbom/build_files.py`, `_sbom_candidates`:
  `legal-info/buildroot.cdx.json`).

Left out: the images, the sources, the host tools.

```
a6bd5be026725ee9cfc9ccf4e7d917dbdcf83f7cb6ec92d2c996045cdb1b3cbe  .config
a6bd5be026725ee9cfc9ccf4e7d917dbdcf83f7cb6ec92d2c996045cdb1b3cbe  output/legal-info/buildroot.config
7661a721df772b2eee29283bc300bc23d39fa8f8b5bec3f72d7dc2dd91b6d594  output/legal-info/buildroot.cdx.json
21e70247b3ad38f1712972812581bede2a9ef048e0932adeabb0a5a7b9b7d0dc  output/legal-info/manifest.csv
```
