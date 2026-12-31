# What the bill holds, and what it says is missing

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
