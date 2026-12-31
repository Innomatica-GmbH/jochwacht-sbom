# Exit codes

| Code | Meaning |
|------|---------|
| 0    | success — the bill is written, also when it holds no component or only conditional ones (`Found 0 components +3 conditional`), and beside a Yocto build whose image is unknown (incomplete, said in the closing line) |
| 1    | error (network, a crashed reader — the bill is incomplete, diagnosis file written, …) |
| 2    | no supported build system found — declare dependencies manually in `jochwacht-deps.yaml`; markers of unread build systems are named; with `--send` and no terminal, nothing sent |
| 3    | with `--send`: accepted, but Jochwacht could not read the SBOM in (`ingest_failed`, with its reason) |

`jochwacht-sbom status`: 0 the light, 1 `--purpose release` and the version
must not be released, 2 an error or still read in or compared when `--wait`
is over, 3 not read in (`ingest_failed`).
