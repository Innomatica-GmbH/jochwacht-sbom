# A product from several repositories

Name every repository of the product; they make one bill, and `--send` one
version of the product:

```bash
jochwacht-sbom ../firmware ../web-ui --release 3.0.0 --product acme-gateway             # writes ./sbom.cdx.json
jochwacht-sbom ../firmware ../web-ui --release 3.0.0 --dry-run                          # shows what --send uploads
jochwacht-sbom ../firmware ../web-ui --release 3.0.0 --send --yes                      # sends it
```

- The version of the product is required, exactly one of `--release`
  (`JOCHWACHT_RELEASE`, a release) and `--branch` (`JOCHWACHT_BRANCH`, a running
  state), as for `--send`: without it the run ends with a sentence and writes
  no bill. It is never taken from one of the repositories. `--build-dir` names
  the build folder of one repository and is refused with several.
- Each repository is read and reported as a run of its own, its closing lines
  under it; a folder named twice, or one inside another, is refused.
- The repositories are parts of the product, in `metadata.component.components`:
  each with the git tag exactly on its current commit as its version (else
  the commit), the properties `jochwacht:repo-tag` and
  `jochwacht:repo-commit`, and its origin as a `vcs` reference. The origin
  goes without user, password or query; a local path is left out. Its name is
  the origin's repository, else the name its build or `package.json` states,
  else `repo-<n>` — never the folder's name.
- The components stay flat in `components`, each with `jochwacht:repo` and the
  tag and commit of its repository. A component two repositories use stands
  once for each. `components` holds no repository: Jochwacht sees the same
  components as from the single bills together.
- The bill, `.jochwacht/sent.cdx.json` and `.jochwacht/last-upload.json` are
  written in the current directory; the commit goes along as `X-Commit` only
  from `--commit` or `JOCHWACHT_COMMIT`.
