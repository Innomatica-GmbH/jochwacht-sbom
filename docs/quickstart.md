# Quickstart

```bash
pipx install jochwacht-sbom          # or: pip install jochwacht-sbom,
                                    #     or download the standalone binary
jochwacht-sbom .                     # reads your build, writes sbom.cdx.json
                                    # — and transmits NOTHING
```

You now have your own CycloneDX SBOM. A second run replaces the
`sbom.cdx.json` this tool wrote and says so ("previous run replaced"); a file
of that name the tool did not write is left untouched (exit 1).

The standalone Linux binary has its own SBOM — Python and every library
bundled into it, from version 0.21.0 on: it is attached to each GitHub release
as `jochwacht-sbom-<version>-linux-x86_64.cdx.json` and
`jochwacht-sbom-<version>-linux-aarch64.cdx.json` (ARM build hosts, from
0.22.0 on), with its `.sha256`, next to the binary. A release is published only when no library of the binary and
of the locked resolution (`ci/release/runtime.txt`) has a known vulnerability
at release time (pip-audit over the hashed locks in `ci/release/`); pip on
your machine resolves the wheel's dependencies anew.

More options: `jochwacht-sbom --help` — including `--sbom PATH` (write the
SBOM elsewhere) and `--with-tools` to additionally use native package-manager
CLIs for higher-fidelity results.
