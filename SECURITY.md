# Security Policy

`jochwacht-sbom` sends nothing unless you run it with `--send`. A send holds
the whole SBOM: component names, versions and purls, and licence, CPE and
manufacturer where your build states them; from a Yocto or Buildroot build also
the delivered files, with their names or paths inside the image and their
SHA-512. It never holds source code or file contents, the text of a patch, an
absolute path, a host name or a user name. Verify it yourself with `--dry-run`,
and see [what goes up](docs/sending.md).

## Reporting a vulnerability

Please report security issues privately to **office@innomatica.de**
(subject: `SECURITY jochwacht-sbom`). We aim to respond within 48 hours.
Please do not open public issues for security reports.
