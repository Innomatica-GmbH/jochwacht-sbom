# jochwacht-sbom

> **Renamed on 01.10.2026** — same tool, same code line, new name: the old one
> collided with a registered trademark. `pipx install jochwacht-sbom`. From
> 0.9.0 on, GPL-3.0-or-later; releases up to 0.8.6 stay MIT. Every release
> under the earlier names is withdrawn from PyPI.

### Only what you actually ship

A Python lockfile holds the resolution for *every* environment the resolver
considered — `uv.lock` writes one entry per resolution, each with its own
markers. Tell the tool what you ship and the rest stops counting as yours:

```bash
jochwacht-sbom . --target-env "python=3.10;platform=linux;arch=aarch64,x86_64"
```

Comma multiplies, semicolon separates the axes. Keys: `python`, `platform`,
`arch`, `system`, `os`, `implementation`. Resolutions no target reaches are
kept in the bill as `scope="excluded"` with the reason — nothing is deleted,
so your bill still agrees with your lockfile. Without the flag nothing is
evaluated and the output is unchanged.

Both places a condition can sit are read: the package entry and the
dependency edge (`uv.lock` writes it in either). A package that only a false
edge leads to is not shipped either.

A marker that needs something you did not declare is **not** guessed: it
counts as shipped, with a note. Otherwise the answer would depend on the
machine that ran the scan.

One thing to get right yourself: `--target-env` must be the environment you
really ship. Nothing checks it against your `requires-python`, so declaring
3.10 while shipping 3.12 produces an exclusion that is simply wrong.

### After the build: the build folder

Run after the build, the tool reads what the build states. A version a
configured CMake build resolved names where it came from:
`jochwacht:evidence:version`, file and entry
(`build/CMakeCache.txt: _OPENSSL_VERSION`). A component your sources name
but your build switched off (paho.mqtt.c built with OpenSSL: LibreSSL) is
listed as excluded, "not in the build", with `jochwacht:not-in-build`; it is
no gap. A configured **Meson** build (`meson-info/`) decides the same way:
a dependency it found carries the version it found
(`build/meson-info/intro-dependencies.json: freetype2`), one it did not
find is "not in the build". A configured CMake build also names the CMake
files it read (`CMakeFiles/Makefile.cmake`, or `build.ninja`): what a file
it did not read declares is "not in the build" too, and so is a
`find_library` the cache records as `…-NOTFOUND`. A **cross build**
(`CMAKE_CROSSCOMPILING` in `CMakeFiles/<version>/CMakeSystem.cmake`) takes
no version from the machine the tool runs on: what pkg-config or the
packages of this machine say is not what the target links. **Without a
build folder** (no CMake cache, no configured Meson build, no `config.log`)
the tool takes no version from this machine either: what is installed there
is not your product's, and the component keeps "version missing". A **vcpkg**
build (manifest mode, `vcpkg_installed/` in the build folder, or beside
`vcpkg.json` after `vcpkg install`) decides its ports: each carries the
version vcpkg installed, with `jochwacht:evidence:version`
(`build/vcpkg_installed/vcpkg/status: openssl 3.5.10`), its port version
and the licence of the port's `vcpkg.spdx.json`; a port vcpkg did not
install for your triplet (`"platform": "windows"` on Linux) is "not in the
build". A library CMake found in vcpkg's install is that port, one row. A
port your CMake files use only in tests is excluded. A completed
**configure** run (`config.log` of GNU Autoconf, `configure: exit 0`) says
what configure found: found is in the build, with the version
`pkg-config --modversion` gives for the search path the run had
(`PKG_CONFIG_PATH`, `PKG_CONFIG_LIBDIR`), `jochwacht:evidence:version`
`build/config.log: openssl (pkg-config --modversion)`; not found is "not in
the build". The version is asked only on the machine the run was made on,
only of the `pkg-config` on your PATH (a tool the log names is never run),
and in a cross build only with `PKG_CONFIG_LIBDIR`, your sysroot; a run of
another machine or a cross build also stops the tool from taking versions
of this machine's packages. A **Zephyr** build (`west build`, also with
sysbuild and mcuboot) decides what is in the image. The
`compile_commands.json` of each image names every source compiled and
every include folder; every Zephyr build folder found counts. A west project
the images compiled no source and no include folder of is "not in the
build". A west project or git submodule not
fetched is no entry at all. The package files of the tools, tests and docs
inside the west workspace (pip, Cargo, npm, Go) are "not in the build" too;
those of a project beside the workspace stay its own. A west project that
states itself in `zephyr/module.yml` (`security: external-references`, as
`west spdx` reads it) carries that version, CPE and purl
(`tf-psa-crypto 1.1.1`,
`cpe:2.3:a:trustedfirmware:tf-psa-crypto:1.1.1:*:*:*:*:*:*:*`),
with the commit west pinned as `jochwacht:git-commit`; the others carry the
commit. Zephyr itself is an entry with the kernel version the image was
built from (`build/<app>/zephyr/include/generated/zephyr/version.h`) and
`cpe:2.3:o:zephyrproject:zephyr:4.5.0:*:*:*:*:*:*:*`; built from the release tag
(`BUILD_VERSION v4.5.0`) its purl is
`pkg:github/zephyrproject-rtos/zephyr@v4.5.0`, otherwise
`pkg:generic/zephyr@4.5.0`. A build that does not state what it compiled (an
image of `domains.yaml` without its build folder, `compile_commands.json`
unreadable or naming nothing of the workspace, builds of several west
workspaces) is not guessed from: the bill lists the workspace, and the run
says why. Without a build folder the
run says that it read the west workspace, not the image. Every build
folder inside the scanned folder is read; one elsewhere you name with
`--build-dir` (its path never enters the bill):

```bash
jochwacht-sbom . --build-dir ../out/build
```

Without a build folder the bill is the same as before.

What the build folder adds, measured with this version on the real
excerpts of two projects in tests/fixtures (their build files and build
folder), the same sources once without and once with the build folder
(tests/stories/test_story_705.py). Not counted: versions the tool reads from
the packages installed on the machine it runs on, which differ from machine
to machine. On the full mosquitto tree, after the build: 14 in the product,
4 without a version, 8 stated, 4 not in the build.

| Project | Build | Without the build folder | After the build |
|---|---|---|---|
| mosquitto 6e68a2b | CMake, vcpkg | 16 components in the product, 16 without a version | 11 in the product, 4 without a version; 8 versions with the build's evidence; 4 not in the build |
| openvpn 7812694 | configure | 13 in the product, 13 without a version | 13 in the product, 11 without a version; 2 versions with the build's evidence; 1 not in the build |

So in CI, run the tool after the build, in the same workspace. Examples,
each checked on the build of mosquitto: [GitHub Actions](docs/ci/github-actions.yml),
[GitLab CI](docs/ci/gitlab-ci.yml), [Jenkins](docs/ci/Jenkinsfile).

### If you installed this tool under its earlier name

Remove that installation and install this one — there is no forwarding
command and no alias package, so the move is a clean swap rather than a
layer:

```bash
pipx uninstall <the old package>   # whichever name you installed
pipx install jochwacht-sbom
```

One thing does carry over, because it is about a file you already have: a
bill written by **any** earlier release is still recognised as yours, so it
is overwritten in place instead of being refused as somebody else's evidence.
The module path (`jochwacht_sbom`), the exception class and the `JOCHWACHT_*`
environment variables all use the current name.

**Reads your build, writes your bill of materials — locally.** One command in
your project folder produces a CycloneDX SBOM, including from **configured
builds** (`CMakeCache.txt`) and **Yocto/Buildroot build output** that generic
scanners cannot read. The bill is the component inventory the
[EU Cyber Resilience Act](https://jochwacht.dev/en/cra-nis2-guide.html) asks for.

## SBOM generation for embedded builds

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

## Quickstart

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

**`--with-tools` runs the project's own build code.** cmake executes the
`CMakeLists.txt`, Gradle the project's `gradlew` and build scripts, Maven its
plugins, Conan the `conanfile.py`, and these tools write into the project and
download from the network as they do in a build. Use it only on code you
trust — never on a pull request from a fork in CI. Without the flag no build
code of the project is run but one: in a Buildroot build (a folder with
Buildroot's `.config`) the default run calls `make show-info`, which
evaluates that build's makefiles to list its packages; `--no-make` turns it
off — use it, like leaving out `--with-tools`, for code you do not trust and
on pull requests from forks in CI. make gets only `PATH`, `HOME`, the
locale, `TMPDIR` and `TZ` from your environment, no token. The tools the
default run calls do not use the network: `make show-info`, `pkg-config`,
`dpkg` and `rpm` for the versions of system libraries, and `go list`, which
runs offline — it reads only your local Go module cache and never downloads
a module or a toolchain (when something is missing there, the run says so).

**Only the folder you give it.** A link that leads out of the scanned folder
is not followed, and the run names it ("Not followed, a link out of the
scanned folder: var/run"). A file or folder you may not read is named as not
read; the run goes on. One exception, for `make show-info` in a Buildroot
`O=` folder: make runs in the Buildroot tree that folder's Makefile names,
also outside the scanned folder; `--no-make` keeps it out.

**What the project states.** Licence and checksum come from the lockfile
where it states them (npm: `license`, `integrity` as SHA-512), never looked
up. The same for yarn v1 and pnpm (`integrity`) and Cargo.lock (`checksum` as
SHA-256). go.sum's `h1:` is the Go directory hash, no checksum of a file: it stands as
the property `jochwacht:go-h1`. Yarn Berry's `checksum` hashes yarn's own
cache archive, not the published package, and is not taken over. The root of the bill is the project your `package.json` names, with its
version and licence, not the folder. The bill holds no dependency graph; the
run says so, and says how many components lack a licence or a checksum.

**An incomplete bill says so.** A lockfile the tool cannot understand
(broken JSON, TOML or YAML) is named in the last line of the run: "Bill
incomplete: … not read or not understood, what they hold is not in the
bill", with the file and the reason; the run never calls an empty result
"plausible" then. Besides `requirements.txt`, every `requirements*.txt`
(`requirements_all.txt`, `requirements-dev.txt`) and every `*.txt` in a
folder `requirements/` is read; `-r FILE` is followed as pip does, inside
the scanned folder. A file named as development material (`dev.txt`,
`requirements-test.txt`, `requirements_test_pre_commit.txt`) gives excluded
components when production stands beside it: a requirements file not named
so, or the dependencies `pyproject.toml` (`[project].dependencies`, Poetry),
`setup.cfg` or `setup.py` (`install_requires`) state. The run names every
requirements file it read with its number ("requirements_all.txt (1196)");
a line in `.jochwachtignore` leaves one out. A constraints file
(`requirements-constraints.txt`, or a file only a `-c` names) pins
versions and installs nothing: it is named in the run, not read. A `pnpm-lock.yaml` with two documents is read; the first,
pnpm's own environment, is not the product.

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

**Nothing leaves your machine.** The default run transmits nothing.

### Sending it to your Jochwacht subscription

With a subscription, `--send` sends the SBOM written here to Jochwacht
(`POST /v1/sbom-uploads` of the REST API v1), and `jochwacht-sbom status`
reads the light of that upload.

`--send` always needs the version you send, named by exactly one of:

- `--release <version>`: a release, a fixed version (for example `3.3.3`).
  A new release is checked in full; sending the same release again replaces
  its SBOM.
- `--branch <name>`: a running state by its branch (for example `develop` or
  `bugfix/test123`). Every upload of that branch replaces the one before.

Both at once, or neither, stops the run before anything is read: nothing is
sent. The version is never taken from what is scanned, not even from a git
tag on the commit.

By hand, a release:

```bash
export JOCHWACHT_API_KEY=…            # create the key in the portal; never on the command line
export JOCHWACHT_PRODUCT=prd_…        # your product in the portal (its id or its name)
jochwacht-sbom . --send --release 3.3.3      # shows what goes up and asks
```

By hand, the state of `develop`:

```bash
jochwacht-sbom . --send --branch develop
```

In CI, the pipeline names the version in `JOCHWACHT_RELEASE` or
`JOCHWACHT_BRANCH`. A tagged commit runs two pipelines, and they are two
versions: the tag pipeline sends the release, the branch pipeline the state
of its branch. In GitLab CI, for example:

```bash
# the key and the product come from the pipeline's secrets and variables
if [ -n "$CI_COMMIT_TAG" ]; then
  export JOCHWACHT_RELEASE="$CI_COMMIT_TAG"           # tag pipeline: v3.3.3
else
  export JOCHWACHT_BRANCH="$CI_COMMIT_BRANCH"         # branch pipeline: main, develop, …
fi
jochwacht-sbom . --send --yes          # writes sbom.cdx.json and sends it
jochwacht-sbom status --wait 600       # 0 the light, 1 a release that must not be released, 2 error, 3 not read in
```

In GitHub Actions the same with `github.ref_type` (`tag` or `branch`) and
`github.ref_name`. `JOCHWACHT_COMMIT` and `JOCHWACHT_PURPOSE` are read too.

Without `--yes`, `--send` shows what goes up and asks. Without a terminal
there is nobody to ask: nothing is sent, and the run ends with exit 2. In CI,
give `--yes`.

**What goes up.** `--send` uploads the full bill, with every field it holds:
every component with name, version and purl, and licence, CPE and
manufacturer where your build or lockfile states them; and from a Yocto or
Buildroot build directory the delivered files (their names or paths inside the image,
with SHA-512), the image files, patches by type, the creator the build
proves. It is written first to `.jochwacht/sent.cdx.json`, exactly as sent,
so you can open it before saying yes. `--dry-run` prints the same bytes and
sends nothing (only `serialNumber` and `timestamp` are new on every run);
`--output FILE` writes them to a file, for example for the portal's upload
form. Two things never go up: the text of a
patch stays on your machine (the upload names each patch by its SHA-256 and
size; it can be your own source code, and TR-03183 does not ask for it), and
the name of the scanned folder (the product name is the one your build
states, else `--product`, else `product`). No absolute path, host name or
user name is in it.

- The key comes from `JOCHWACHT_API_KEY`, the address from `JOCHWACHT_API_URL`
  (default `https://api.jochwacht.dev`). Only https, no redirect is followed,
  the key is never printed or saved.
- `--send` needs the product: `--product` or `JOCHWACHT_PRODUCT`, its id
  `prd_…` or its name as in the portal. The product must exist in the portal;
  the upload never creates one (an unknown product is `404 not_found`).
- `--send` needs exactly one of `--release` (`JOCHWACHT_RELEASE`) and
  `--branch` (`JOCHWACHT_BRANCH`), at most 100 characters; a longer one is
  refused, never shortened. The upload names the version and its kind: a
  release is a `tag`, a branch a `branch` (the API's `X-Version-Kind`). The
  commit goes along as `X-Commit`: `--commit` or `JOCHWACHT_COMMIT`, else the
  commit of the scanned folder's `.git` (with several repositories only
  `--commit` or `JOCHWACHT_COMMIT`).
- Without `--send`, the run shows the version the scanned content states, when
  there is one: the one git tag exactly on the current commit, else the product
  version a Buildroot or Yocto build states when it is yours and not the tool's
  default (Buildroot's own version, Yocto's PV "1.0"). It labels the local bill
  and is never the version of a send. With `--release` or `--branch` the local
  bill keeps the version the build states and carries the named one beside it;
  the upload carries the named one as the version. A new release is a new
  version; a branch is replaced by every upload; a release in the field that
  gets other content waits until a person confirms it in the portal (the run
  names the page and ends with exit 1). Over your package's
  uploads per product and day the SBOM counts all the same, and its TR-03183
  check waits; the output says so.
- Whether an upload is a new version is decided by the components alone
  (name, version, purl, CPE). A new build with the same components but other
  bytes (timestamp, serialNumber, checksums of the delivered files, patch
  hashes) is not a new version but a new file state of the current version,
  and the answer is `unchanged`: no new run, no report, no alarm, and the
  upload does not count against the daily limit. From then on the newest file
  state is in force: it is the download and the evidence, and if your package
  includes the TR-03183 check and the release is fully checked, that check runs
  on it again. The newest 10 file states of each version are kept; a file state
  that was in force when a report went to the customer is always kept. The file
  in force, byte for byte, sent again adds no file state; only its receipt is
  recorded.
- An enrichment counts only for the file it was made from; when a new file
  state arrives, an enrichment of other bytes no longer counts, not even for an
  older build. A file sent again that was in force earlier is a new file state
  and in force again, and so is the enrichment made from it.
- The service takes an SBOM of up to 20 MB and 10 000 components. A file over
  20 MB is not sent; more components are refused by the service (`422
  sbom_too_many_components`).
- Accepted is not yet read in. The service answers the send with the upload
  `upl_…` and its state: `ingesting`, `ingested` or `ingest_failed`. The
  result (added, removed, unchanged, replaced, waiting for confirmation) comes
  from the upload's status (`status_href`), never from the first answer.
  `--send` asks it until the SBOM is read in, at most `--ingest-wait` seconds
  (default 300, a line on stderr once a minute). After that time the run ends
  with exit 0 and points to `jochwacht-sbom status`. If the service cannot
  read the SBOM in, the run ends with exit 3 and names the service's reason
  (`Ingest failed (<code>): …`); the SBOM in force stays monitored. An SBOM
  that replaces the one in force of an existing version is said in its own
  line ("Replaced: the SBOM in force of version 3.0.0-beta.4 (1187 removed,
  98 added)"). A service from before this contract answers with the result
  at once, and the run reads it as before.
- The answer of the send is kept in `.jochwacht/last-upload.json` (without the
  key). It names the light of THIS upload (`light_href`), so two pipelines on
  one branch never read each other's light. `status` must run in the same
  directory, or get `--status-href`; without a saved answer, `--product prd_…`
  with `--release` or `--branch` asks the light of that version (by default
  for a release whether it may be released, for a branch the build light).
- `status` first asks the state of the saved upload until it is read in
  and prints its result on stderr, then the light. It prints the ready line
  of the light and asks again while the upload is still read in (`503
  upload_ingesting`) or the version is still compared (`503 light_pending`) or the key's call limit is
  reached (`429`), after Retry-After, until `--wait` seconds are over. While
  it waits it says so on stderr once a minute ("waiting: light_pending (1300
  components), 2 of 15 min"); stdout keeps only the ready line. Exit 0:
  the light, green to red — with `--purpose build` it never refuses. Exit 1:
  `--purpose release` and the version must not be released (`422
  release_blocked`: fix before release, or a licence your rule forbids).
  Exit 2: an error, a later upload of the version replaced this one, a
  change that waits for confirmation in the portal, or still read in
  ("Not yet ingested: …") or compared when `--wait` is over. Exit 3: the
  service could not read the upload in (`ingest_failed`, with its reason). Without `--purpose`, a tag is asked with
  `release` and a branch with `build`.
- You can send your own SBOM with `curl` instead; the setup page in the portal
  shows the two lines.

The old `--email`, `--voucher` and `--code` belonged to the free report, which
is no longer offered; with `--send` they end with a message.

### A product from several repositories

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

## What it reads

- dependencies from lockfiles and build files: Conan, vcpkg, CMake, Make
  (`Makefile`, `makefile`, `GNUmakefile`: the names GNU make reads), Cargo,
  npm/yarn/pnpm, Python incl. uv, Go, Maven/Gradle, PHP (`composer.lock`),
  Meson, Alire, .NET/NuGet
  (`packages.lock.json`, `<PackageReference>` in project files with their
  MSBuild imports and central versions,
  `packages.config`) and more,
- **Zephyr workspaces**: the `west.yml` module manifest — every module
  with its pinned revision; after `west build`, only what the image
  compiled (see "After the build"),
- **ESP-IDF, PlatformIO and Arduino**: `idf_component.yml` and the
  component manager's `dependencies.lock` (where it exists, it wins over the
  manifests in its folder and below), `lib_deps` in `platformio.ini` and in the files its
  `extra_configs` adds (inside its folder; Marlin's `[features]` and
  `custom_marlin.*`, which a build script picks from, are named, not read),
  `dependencies` in `library.json`, `depends=` in `library.properties`. A
  version without an operator (`lvgl/lvgl: "9.2.2"`, `fastled/FastLED @
  3.5.0`) is the version; a range (`^0.4.91`) stays a declared range, the
  version unresolved. Neither registry has a purl type:
  `pkg:generic/<namespace>/<name>@<version>` (`pkg:generic/lvgl/lvgl@9.2.2`),
  an Arduino library `pkg:generic/<name>`, a GitHub source
  `pkg:github/<owner>/<repo>@<ref>` — also a GitHub or GitLab archive
  (`…/archive/refs/tags/2.0.6.zip`, a release download): the repository at
  that ref, never the file name; another host's archive keeps its URL as
  `download_url`. A PlatformIO component is its purl: a fork, an archive
  and the registry package of one name and version are two components.
  The PlatformIO `platform` is a component with
  `jochwacht:platform` "platformio"; the framework it brings stands in its
  `platform.json`, which is not read (`jochwacht:not-resolved-reason`).
  `platform_packages`: a `framework-*` ships, a `toolchain-*` or `tool-*`
  is excluded (a tool to build with).
  What stands only in `[env:<board>]` sections of a project with several
  boards is built for those boards only: optional, one
  `jochwacht:condition` `env:<board>` per board, none left out; what every board builds stays.
  Which board builds what is resolved as PlatformIO does: `extends`
  (the last named first), `[env]`, `${section.option}` and `${this.…}`,
  within `platformio.ini` and its `extra_configs`, nothing run; what no
  board reaches is excluded ("platformio: used by no build environment"). A
  `platformio.ini` without any `[env:…]` builds nothing: all it declares is
  excluded so. An `extra_configs` pattern that matches no file (a local
  `platformio_override.ini`) is named in the run; PlatformIO reads none
  either, so the boards resolve as it resolves them. `${sysenv.…}` and a cycle are
  not resolved: those entries stay as declared, and the run names it. A
  file that is the `extra_configs` of a `platformio.ini` above it is read
  with that one. A registry package and a fork's archive of the same name
  are two components. A registry library named without its owner
  (`Servo`) is never matched by name alone: PlatformIO takes a
  framework's library of that name first. It becomes `owner/name` only in
  the boards whose install state says so (`.pio/libdeps/<env>/<lib>/.piopm`,
  `jochwacht:registry-owner-from`); elsewhere it stays with the reason and
  the `owner/name` of the project it may be. `owner/library/name` is
  `owner/name`.
  `idf` itself is the component `esp-idf`
  with the property `jochwacht:platform`. A manifest entry used for some
  targets only (`rules`, `matches`: `if: target in [esp32p4]`) or with
  `require: "no"` is optional, its condition as `jochwacht:condition`; an ESP revision (`0.1.0~2`) is
  `0.1.0` with `jochwacht:idf-component-revision` 2; the lock's
  `component_hash` (a hash over the component's files, no checksum of a
  file) is `jochwacht:idf-component-hash`, the component counts as
  without a checksum,
- **git submodules**: each submodule of `.gitmodules` is a component with
  the commit the project's git index pins (`jochwacht:git-commit`), its
  version the release tag on that commit where the submodule's git has one;
  nothing is asked of a remote. A submodule below test, example or docs
  material is excluded like any file there (`jochwacht:excluded-folder`);
  one below `.github` is the repository's CI configuration, excluded with
  that reason; vcpkg as a submodule (`github.com/microsoft/vcpkg`, also as
  a URL relative to the project's own remote) is a tool to build with,
  excluded by its repository, never by its folder name,
- **copied libraries**: cJSON, sqlite (amalgamation), mbedTLS, lwIP,
  paho.mqtt.c and paho.mqtt.embedded-c copied into the tree (also inside
  `vendor/`) are components with the version their own files state, and
  where (`jochwacht:version-source`, e.g. "from header cJSON/cJSON.h:82-84").
  The list with the version places and the releases whose files state
  another version is `src/jochwacht_sbom/sbom/data/copied_libraries.yaml`.
  That version is the file's; the release may differ, and the run says so.
  A checked-out git submodule of the list without a release tag on its
  commit takes its version from its files the same way; the commit stays
  `jochwacht:git-commit`,
- **Yocto and Buildroot BUILDS**: run the tool in your build
  directory. Yocto: it reads `deploy/images/**/*.manifest` (what is
  actually in your image). Buildroot: in the folder with Buildroot's
  `.config` (the Buildroot tree, or the `O=` output folder) it runs
  `make show-info` itself after a plain `make` and reads every package of
  the configuration with its version, kernel and C library included (a
  few seconds, no network); a `legal-info/buildroot.cdx.json` from
  `make show-info | utils/generate-cyclonedx` is read first, and
  `legal-info/manifest.csv` (`make legal-info`) last. `--no-make` keeps
  `make` out: it executes the build's makefiles, so use it for build
  folders you did not create. The build's own folders (`output/build`
  with the unpacked package sources) are not read as your project. A list
  without the Linux kernel or the C library ends with "Bill incomplete".
  The recipe source tree only says what *could* be built, so the build
  is what counts. The purl of a Yocto package names the recipe it was built from,
  read from the build's pkgdata: `libz1` is `pkg:yocto/zlib@1.2.11`.
  Without pkgdata, or for a package pkgdata does not name, there is no
  purl; the run counts those packages with the reason. The purl names the
  release the build states, as the service's ecosystems do:
  `pkg:yocto/zlib@1.2.11?distro=yocto-4.0` (the image's testdata.json:
  Poky's `DISTRO_VERSION`, else oe-core's `LAYERSERIES_CORENAMES`),
  `pkg:buildroot/busybox@1.37.0?distro=buildroot-2025.08` (the head of the
  `.config`, `# Buildroot 2025.08.2 Configuration`). A build that states no
  release, one with two releases, or a Buildroot development version: no
  distro, and the run says so,
- **Yocto layers, Buildroot external trees, OpenWrt packages, declared**:
  without build output their own recipes and packages are named
  with scope `optional` and the `jochwacht:not-resolved-reason` that the
  build decides what the image holds; use the build system's SBOM (Yocto
  `INHERIT += "create-spdx"`, Buildroot `make show-info |
  utils/generate-cyclonedx`, OpenWrt `CONFIG_JSON_CYCLONEDX_SBOM`). Name
  and version come from literals only: `<PN>_<PV>.bb` or a literal `PV =`,
  `<PKG>_VERSION`, `PKG_NAME`/`PKG_VERSION`; a value with a variable is no
  version, nothing is resolved or run. An image recipe and a package group
  are no component; a Buildroot package with `SITE_METHOD = local` is the
  project's own source. A defconfig that sets `BR2_PACKAGE_<NAME>=y` is
  its `jochwacht:condition` (`defconfig <name>`, one each). An OpenWrt git source's
  `PKG_SOURCE_VERSION` is its `jochwacht:git-commit`. A `.bbappend`
  is named as `yocto-bbappend` in "no reader for". The build output, when
  it is there, replaces a recipe of the same name,
- **unpacked Debian and Alpine images**: run the tool in the image's
  root (for a container: `docker export <container> | tar -x -C rootfs`).
  It reads the installed packages of `var/lib/dpkg/status` resp.
  `lib/apk/db/installed`, each with its release and source package, for
  example `pkg:deb/debian/bsdutils@1:2.38.1-5+deb12u3?arch=amd64&distro=debian-12&upstream=util-linux`;
  from apk also the licence it states. The release comes from
  the image's `etc/os-release`, never from your machine; links in the image
  are followed inside it, never out. An image that names no release is named
  in the last line: its packages cannot be checked,
- names and versions of FPGA IP cores
  (AMD/Xilinx Vivado `.hwh`/`.xci`, Microchip Libero Tcl/`.cxf`,
  Intel/Altera Quartus `*_hw.tcl`),
- your own declarations in `jochwacht-deps.yaml` (supplier, license, purl,
  CPE).

Build outputs (`dist/`, `build/`, `node_modules/`, …) and hidden
directories are never scanned. Project-specific excludes go into a
committed `.jochwachtignore` at the project root — one glob pattern per
line, `#` comments. The collector reads 32 folder levels below the
scanned folder. A folder deeper than that is not read; it is named in
the last line ("Bill incomplete") and in the bill as a
`jochwacht:incomplete` property of `metadata`, with its path. That
property stays in the local bill and is not sent.

**Quality rules**: component identity is (name, version,
ecosystem), for PlatformIO the purl — nested second versions of one package are kept as own rows
(the older nested version is often the vulnerable one); build tools and
system libraries named in build scripts (CMake, Make, Meson, Autotools:
`Doxygen`, `-lanl`, `find_package(Git)`, …) are dropped via a curated
skip list of 954 names — your own `jochwacht-deps.yaml`
declarations are never skipped; `*` and guessed versions are never
reported — a missing version is shown as honestly missing. If no
supported build system is found, no SBOM is written and the tool tells
you exactly what it looks for and where.

This collector is open source so that you can verify that nothing leaves
your machine.

### Versions in C/C++ builds: stated, never guessed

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

## When the tool fails: the diagnosis file

A defect in jochwacht-sbom must not be a silent gap in your bill, and it
must not phone home either. When a reader crashes (or the tool crashes
elsewhere), the run

- continues with the other readers and still writes the SBOM,
- says in red which reader failed (`pom.xml (KeyError)`), that the bill is
  **incomplete**, and that this is a defect in the tool, not in your project,
- writes `jochwacht-sbom-diagnosis.json` next to the SBOM, names the path,
  and asks you to mail it to <support@innomatica.de>,
- ends with exit code 1.

Nothing is sent automatically — the file leaves your machine only if you
send it. Open it first. It contains: tool version, Python version, operating
system, which reader failed, the exception *type*, the call chain inside
jochwacht-sbom, and the file *pattern* the reader was called for (a name from
the tool's own tables, e.g. `pom.xml` or `*.csproj`). It never contains
package names, versions, licenses, file paths, file contents, environment
variables, host names — or the exception message (a `KeyError`'s message is
a key, and a key is often a package name). The boundary is one function,
`own_frames()` in `src/jochwacht_sbom/diagnosis.py`, and `tests/test_diagnosis.py`
runs a fabricated crash against canary data to prove nothing gets through.

A build system the tool does not read yet is **not** a defect: if nothing
readable is found but markers of a known-but-unread build system are
(Bazel, SCons, Keil, IAR, Swift PM, a Yocto `.bbappend`, …), the run keeps
exit code 2, names the markers by label and count (`bazel (2), keil (1)`),
and writes the same file with `"kind": "unsupported_build"` — labels and
counts only, no file names. Next to a build system it does read, the bill is
written and the last line says it is incomplete ("Bill incomplete: build
files this collector has no reader for … bazel (2)"); no diagnosis file is
written. Developers who want the
plain traceback set `JOCHWACHT_SBOM_TRACEBACK=1` (the pre-rename
`JOCHWACHT_SBOM_TRACEBACK` is still read, so existing setups keep working).

## Exit codes

| Code | Meaning |
|------|---------|
| 0    | success — the bill is written, also when it holds no component or only conditional ones (`Found 0 components +3 conditional`), and beside a Yocto build whose image is unknown (incomplete, said in the closing line) |
| 1    | error (network, a crashed reader — the bill is incomplete, diagnosis file written, …) |
| 2    | no supported build system found — declare dependencies manually in `jochwacht-deps.yaml`; markers of unread build systems are named; with `--send` and no terminal, nothing sent |
| 3    | with `--send`: accepted, but Jochwacht could not read the SBOM in (`ingest_failed`, with its reason) |

`jochwacht-sbom status`: 0 the light, 1 `--purpose release` and the version
must not be released, 2 an error or still read in or compared when `--wait`
is over, 3 not read in (`ingest_failed`).

## Privacy

The tool works locally and transmits nothing. Innomatica's privacy policy:
<https://jochwacht.dev/en/privacy.html>.

## About

`jochwacht-sbom` is the free entry point to
[Jochwacht](https://jochwacht.dev) — the CRA/NIS2 compliance toolchain for
embedded software teams by [Innomatica GmbH](https://jochwacht.dev/impressum.html).
The server side (enrichment, vulnerability monitoring, reports) is a
commercial product; this repository contains the complete client.

Maintained by Innomatica; the roadmap follows the product. Issues and PRs are
welcome — please report security topics per [SECURITY.md](SECURITY.md).

## License

GPL-3.0-or-later, Copyright (C) 2026 Innomatica GmbH — see [LICENSE](LICENSE).
Releases up to and including jochwacht-sbom 0.8.6 were published under the MIT
License and remain available under it. The GPL keeps the one argument this
tool is published for intact: anyone can read, run and verify what it does,
and improvements to it stay open.
