# jochwacht-sbom

Reads your build and writes a CycloneDX SBOM, on your own machine.

![Your build goes into jochwacht-sbom, which writes sbom.cdx.json](https://raw.githubusercontent.com/Innomatica-GmbH/jochwacht-sbom/main/docs/img/how-it-works.svg)

## Install and run

```bash
pipx install jochwacht-sbom     # or: pip install jochwacht-sbom
jochwacht-sbom .
```

```text
jochwacht-sbom 0.26.1 — scanning mosquitto/
...
Found 10 components (cmake, make, vcpkg) in 46 build files.
...
Wrote sbom.cdx.json (10 components).
Nothing was transmitted.
```

There is also a [standalone Linux binary](https://github.com/Innomatica-GmbH/jochwacht-sbom/blob/main/docs/quickstart.md).

## What it reads

![What jochwacht-sbom reads: package managers, embedded projects, builds and images](https://raw.githubusercontent.com/Innomatica-GmbH/jochwacht-sbom/main/docs/img/what-it-reads.svg)

Run it after your build: it then also takes what the build states, such as the versions CMake or Meson resolved.
[Every format in detail](https://github.com/Innomatica-GmbH/jochwacht-sbom/blob/main/docs/reads.md).

## Where it runs

![jochwacht-sbom runs on your machine or in your CI; the SBOM is sent to Jochwacht only with --send](https://raw.githubusercontent.com/Innomatica-GmbH/jochwacht-sbom/main/docs/img/where-it-runs.svg)

Nothing is sent unless you add [`--send`](https://github.com/Innomatica-GmbH/jochwacht-sbom/blob/main/docs/sending.md).
CI examples: [GitHub Actions](https://github.com/Innomatica-GmbH/jochwacht-sbom/blob/main/docs/ci/github-actions.yml), [GitLab CI](https://github.com/Innomatica-GmbH/jochwacht-sbom/blob/main/docs/ci/gitlab-ci.yml), [Jenkins](https://github.com/Innomatica-GmbH/jochwacht-sbom/blob/main/docs/ci/Jenkinsfile).

## Before you run it

`--with-tools` runs the project's own build code: use it only on code you trust.
In a Buildroot folder a plain run calls `make show-info`; `--no-make` turns that off.
[What a run executes and reads](https://github.com/Innomatica-GmbH/jochwacht-sbom/blob/main/docs/safety.md).

## With Jochwacht

With a subscription, [Jochwacht](https://jochwacht.dev) checks your SBOM against known vulnerabilities every day and drafts your CRA reports.
This repository holds the complete client.

## More

- [All details](https://github.com/Innomatica-GmbH/jochwacht-sbom/blob/main/docs/README.md)
- [Security](https://github.com/Innomatica-GmbH/jochwacht-sbom/blob/main/SECURITY.md) · [Privacy](https://jochwacht.dev/en/privacy.html)
- Renamed on 01.10.2026: [moving from the earlier name](https://github.com/Innomatica-GmbH/jochwacht-sbom/blob/main/docs/renamed.md)

## License

GPL-3.0-or-later, Copyright (C) 2026 Innomatica GmbH, see [LICENSE](https://github.com/Innomatica-GmbH/jochwacht-sbom/blob/main/LICENSE).
Releases up to 0.8.6 are MIT.
