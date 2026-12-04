# Lockfiles for #417 (checksums), each an unchanged excerpt of a real file

- `cargo/Cargo.lock`: NLnetLabs/routinator f1512af (2026-12-03), the header
  the first two registry packages (adler2, android_system_properties) and
  routinator (the crate itself, no source). Checksum of adler2 2.0.1 = crates.io's (checked 04.12.2026).
- `yarn1/yarn.lock`: pinterest/querybook (yarn lockfile v1), the header and
  two `@babel/code-frame` entries.
- `berry/yarn.lock`: jestjs/jest aa88f7c (2026-11-11), Yarn Berry, the header
  and the first entries. Berry's `checksum` of @11ty/gray-matter 1.0.0
  (e3767a3c…) is not the npm tarball's sha512 (ee624997…, registry).
- `pnpm/pnpm-lock.yaml`: home-assistant/core `tests/e2e/pnpm-lock.yaml`,
  whole (two documents: pnpm's own environment, then the project).
- `go/go.mod`: coredns/coredns go.mod, shortened to two requirements;
  `go/go.sum`: the four go.sum lines of coredns for these two modules.
