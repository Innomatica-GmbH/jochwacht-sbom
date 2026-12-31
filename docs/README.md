# jochwacht-sbom

The details of the tool, one file per topic.

- [SBOM generation for embedded builds](overview.md): what the tool is for
- [Quickstart](quickstart.md): install, first run, the standalone binary
- [What it reads](reads.md): build systems, lockfiles, images, quality rules
- [After the build: the build folder](build-folder.md): what a configured build adds
- [Only what you actually ship](target-env.md): `--target-env`
- [What ships, per ecosystem](scopes.md): Go, JavaScript, Python, Maven, Gradle, vcpkg
- [Versions in C/C++ builds](versions.md): stated, never guessed
- [What the bill holds](bill.md): licence, checksum, an incomplete bill
- [What a run executes and reads](safety.md): `--with-tools`, `--no-make`, links
- [Privacy](privacy.md)
- [Sending it to your Jochwacht subscription](sending.md): `--send` and `status`
- [A product from several repositories](multi-repo.md)
- [Exit codes](exit-codes.md)
- [When the tool fails](diagnosis.md): the diagnosis file
- [The earlier name](renamed.md): moving an installation
- [About](about.md)
- [License](license.md)

CI examples: [GitHub Actions](ci/github-actions.yml), [GitLab CI](ci/gitlab-ci.yml),
[Jenkins](ci/Jenkinsfile). Design decisions: [adr/](adr/0001-target-architecture.md).
