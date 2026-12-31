# Versions in C/C++ builds: stated, never guessed

A component gets a version only where the project states one. A requirement
is not a version: `find_package(X 1.2)`, `PKG_CHECK_MODULES(X >= 1.2)` and a
`Cargo.toml` requirement without `Cargo.lock` (`serde = "1.0"` means `^1.0`
to Cargo; only `=1.0.197` names one version) stay the declared range
(`jochwacht:declared-range`), the version open.

- **FetchContent / ExternalProject** in `CMakeLists.txt` and every `*.cmake`:
  the version is the tag in `GIT_TAG` or the version in the `URL` archive name,
  also through a variable the project sets exactly once to a literal
  (protobuf: `GIT_TAG "${abseil-cpp-version}"` with
  `set(abseil-cpp-version "20250814.1")`). A variable set twice, an
  `option()`, a `CACHE` entry (`-D` overrides it) or a branch gives no version.
- **Conan recipes** (`conanfile.py`, read without running it): literal
  requirements, and the entries of `conandata.yml` a recipe loops over
  (`for req in self.conan_data["requirements"]: self.requires(req)`), with the
  condition around the loop. A range stays a range. A `conanfile.py` with
  Jinja syntax (`{%`, `{{`) that is no Python is a template for `conan new`,
  not a recipe: it is skipped.
- **Meson wraps** (`subprojects/*.wrap`) are a fallback: Meson builds one only
  when the system lacks the dependency, and which one was built is not in the
  files. A wrap therefore never sets the version. It is noted on the
  component that the wrap provides, under the exact name in `[provide]` or
  the wrap's own name, as `jochwacht:fallback-version` (a `[wrap-file]`, or a
  `[wrap-git]` at a release `x.y.z`), `jochwacht:fallback-commit` or
  `jochwacht:fallback-revision` (a branch such as `main`, no version), plus
  `jochwacht:fallback-source`. A name that two wraps provide gets none.
- **.NET / NuGet**: `packages.lock.json` (the resolved versions) and
  `packages.config` as written. A project file (`.csproj`, `.fsproj`,
  `.vbproj`) is read as MSBuild evaluates it, without running anything:
  - with the nearest `Directory.Build.props` and `Directory.Build.targets`
    above it, `Directory.Packages.props` (central versions), and every
    `<Import>` whose path the files read state, inside the scanned folder
    (Polly: `eng/$(ProjectType).targets`);
  - a version through a property those files set (`Version="$(LogVer)"`);
  - a reference under a condition (`ItemGroup Condition=…`, `<Choose>`) is
    optional with the condition as `jochwacht:condition`. A version that
    depends on the target framework gives one component per version, each
    optional with its condition, none picked;
  - not followed, never guessed: an import or a version whose property the
    SDK sets (dotnet/iot: `$(RepositoryEngineeringDir)`). The version stays
    open (`jochwacht:not-resolved-reason`), the import is named in the
    closing "Bill incomplete" line. A package from an imported file says
    where it stands (`jochwacht:msbuild-file`).
