# What ships, per ecosystem

**Go: the built modules.** With Go installed, the bill holds the modules
`go list -deps` names for the build, one version each. Without Go, a
`vendor/modules.txt` is the list. Without either, the bill holds the
`require` lines of `go.mod`, each marked `jochwacht:version-unresolved`, and
the run ends with "Go toolchain missing" — or, with a Go older than the
`go` line asks for, "Go toolchain too old" and the version needed. go.sum is not a list of the build
and is no longer read as one. The Go standard library stands as
`pkg:golang/stdlib@<version>`, with the version `go.mod` fixes (its
`toolchain` line, or a `go` line with three parts) and where it came from.
A bare `go 1.22` fixes none: the entry has no version and the declared
range `>=1.22`. The Go installed on the machine running the scan is never
the version: it is not what your build uses.

**JavaScript development packages.** A package only development needs is
excluded. `package-lock.json` (v2, v3) states it per package (`dev`,
`devOptional`; `optional` is optional). `pnpm-lock.yaml` and `yarn.lock`
(Classic and Berry) state nothing: the collector follows the lockfile's
own dependencies from the `dependencies`, `optionalDependencies` and
`devDependencies` of the project's `package.json` files (workspaces too),
and what only `devDependencies` reach is excluded (yarn.lock: "reached
only from devDependencies of package.json, not shipped"). That graph is
used for this decision only; the bill holds none. A package no
`package.json` entry reaches stays shipped. A workspace below test
material ships nothing. A `yarn.lock` without a `package.json` beside it
(a Kotlin/JS `kotlin-js-store`) is named at the end of the run: its
packages are all listed as shipped.

**Python development sections.** A package that stands only in the
`develop` section of `Pipfile.lock` is excluded ("development only, not
shipped"); one in `default` is required. A package of `poetry.lock`
without the group `main` (Poetry 2: `groups`; before 1.5: `category`) is
excluded the same way, its groups named in the reason; a package of an
extra (`optional = true`) is optional, `jochwacht:condition` "poetry.lock:
extra <name>".

**Maven scopes.** A dependency in `pom.xml` with `<scope>test</scope>` is
excluded ("needed for tests only, not shipped"), `provided` too ("supplied
by the runtime environment"), `system` as "local jar, not resolved";
compile and runtime are required, an `import` (a BOM) and every
`<dependencyManagement>` pin are no dependency. A dependency of a build
plugin is excluded as a tool to build with. A version `${property}` and a
version left to `<dependencyManagement>` come from the pom and from its
parents inside the scanned folder (`<relativePath>`, `../pom.xml` by
default, when that file is the parent the pom names). Nothing above the
scanned folder is read and no parent is fetched: such a parent is named in
the run, and what it would set stays open with
`jochwacht:not-resolved-reason` ("parent pom outside the scanned folder",
"parent pom from a repository, not fetched"). An open version keeps the dependency, its range is the
placeholder. A dependency at `${project.version}` is a module of the
project itself.

**Gradle lockfiles.** A coordinate of a `gradle.lockfile` ships when a
runtime classpath that is not one of the tests holds it
(`runtimeClasspath`, `releaseRuntimeClasspath`; not `testRuntimeClasspath`).
One on a compile classpath only (`compileOnly`, as Maven's `provided`) is
excluded as "gradle compileOnly: on the compile classpath only, not
shipped". One only in test classpaths, annotation processors or build
tools is excluded, the configurations named in the reason.
Without a lockfile the entries of a Gradle version catalog
(`libs.versions.toml`) are optional with `jochwacht:not-resolved-reason`
"Gradle version catalog: declared, its use in the build scripts not read":
build scripts are not read.

**vcpkg features.** The dependencies of every feature in `vcpkg.json` are
in the bill, each with `jochwacht:vcpkg-feature` naming the feature. A
feature in `default-features` is built: its dependencies are required. A
feature named `tests` or `test` builds the tests: its dependencies are
excluded ("needed for tests only, not shipped"). Any other feature is built
only when asked for: optional, with `jochwacht:condition` "vcpkg.json:
feature <name>".
