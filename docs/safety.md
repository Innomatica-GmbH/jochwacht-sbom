# What a run executes, and which files it reads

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
