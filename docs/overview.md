# SBOM generation for embedded builds

**Reads your build, writes your bill of materials — locally.** One command in
your project folder produces a CycloneDX SBOM, including from **configured
builds** (`CMakeCache.txt`) and **Yocto/Buildroot build output** that generic
scanners cannot read. The bill is the component inventory the
[EU Cyber Resilience Act](https://jochwacht.dev/en/cra-nis2-guide.html) asks for.

Most SBOM tools catalog package registries — npm, PyPI, Go, Cargo. Embedded software
is built differently: CMake, Make, Meson and Autotools source trees, Yocto images,
Buildroot, Zephyr modules, vcpkg manifests. That is what jochwacht-sbom reads.

**What you get:**

- A CycloneDX bill of materials from your **build**, not just from lockfiles —
  1.6 by default, `--cyclonedx 1.7` for the current specification —
  including the C/C++ worlds that have no package manager. Versions of system
  libraries come from the linked system (pkg-config), and only beside a build
  folder made on this machine: never guessed.
- **License and supplier** as your build and your `jochwacht-deps.yaml` state them.
  Jochwacht subscribers get them completed from a curated knowledge base on the
  server.
- Test material, examples and build tools **marked as excluded** instead of counted
  as product components. Conditional dependencies are marked **optional** instead
  of being guessed into the product.
- **Nothing leaves your machine by default.** The standard run writes `sbom.cdx.json`
  next to your project and transmits nothing.

**Why not a generic scanner?** Measured on 2026-09-09 against syft 1.51.1 across six
embedded projects (CMake, Zephyr, Yocto, Buildroot): the generic scanner produced
zero product components for these builds. For registry ecosystems (npm, PyPI, Go),
generic scanners work well — embedded builds are the gap this tool exists for.

```
pipx install jochwacht-sbom
jochwacht-sbom .         # writes sbom.cdx.json, sends nothing
```
