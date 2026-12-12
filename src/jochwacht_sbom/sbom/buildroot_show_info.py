"""Buildroot's package list from ``make show-info`` (F26, Befund 37 of #872).

Shared file: the open collector carries a generated copy (ci/sync-twin.py).
Standard library only.

After a plain ``make`` Buildroot writes no SBOM file; ``make show-info``
prints every package of the configuration as JSON (since 2020.02), without a
network and in seconds. The tool runs it itself, but only when its caller
allows it: running make executes the build's makefiles, so whoever reads
foreign build folders (a service provider, CI with customer artefacts, a
portal import, a corpus of public repositories) never asks for it. make gets
a small environment (no tokens, no BR2_* overrides) and nothing is written
besides what every make call in that build regenerates (.br2-external.*).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

#: Origin of a package list read from ``make show-info``.
ORIGIN_SHOW_INFO = "make show-info"
#: Upper bound for one ``make show-info`` (8 s measured on 2026.02.3).
SHOW_INFO_TIMEOUT_S = 300
#: show-info types that are packages of the product or the build machine;
#: "rootfs" entries are file-system steps, no package (as generate-cyclonedx).
_SHOW_INFO_TYPES = ("target", "host")
#: The environment make gets: what finds the tools and the locale; no token,
#: no MAKEFLAGS of a parent make, no BR2_EXTERNAL that would change the build.
_MAKE_ENV_KEYS = ("PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "TZ")


def _within(path: Path, root: Path) -> bool:
    try:
        return path.resolve(strict=True).is_relative_to(root.resolve(strict=True))
    except OSError:
        return False


def is_buildroot_config(path: Path) -> bool:
    """Whether *path* is a Buildroot .config (header or BR2_ symbols)."""
    if not path.is_file():
        return False
    try:
        with path.open(encoding="utf-8", errors="replace") as fh:
            head = fh.read(65536)
    except OSError:
        return False
    return bool(re.search(r"^#\s*Buildroot\s+\S+\s+Configuration", head, re.M)
                or re.search(r"^BR2_\w+=", head, re.M))


def _generated_makefile_source(makefile: Path) -> Path | None:
    """The Buildroot tree an O= folder's generated Makefile names, or None."""
    text = makefile.read_text(encoding="utf-8", errors="replace")
    m = re.search(r"^MAKEARGS\s*:=\s*-C\s+(\S+)", text, re.M)
    return Path(m.group(1)) if "Automatically generated" in text and m else None


def _candidates(build_dir: Path) -> list[Path]:
    """*build_dir*, its output/ and, for output/ itself, nothing above it."""
    found = [build_dir]
    nested = build_dir / "output"
    if nested.is_dir():
        found.append(nested)
    return found


def buildroot_make_dir(build_dir: Path) -> Path | None:
    """The folder of a configured Buildroot build to run ``make`` in, or None.

    In-tree: the Buildroot tree (Makefile, package/, .config) is *build_dir*.
    O=: the output folder (*build_dir* or its output/) holds .config and the
    Makefile Buildroot generated there. .config and Makefile lie inside
    *build_dir*, links resolved.
    """
    for root in _candidates(build_dir):
        config, makefile = root / ".config", root / "Makefile"
        if not (_within(root, build_dir) and _within(config, build_dir)
                and _within(makefile, build_dir) and is_buildroot_config(config)
                and makefile.is_file()):
            continue
        if (root / "package").is_dir() or _generated_makefile_source(makefile) is not None:
            return root
    return None


def tree_above(build_dir: Path) -> Path | None:
    """The in-tree Buildroot folder when *build_dir* is its output/ (the
    customer pointed at output/ instead of the folder with .config)."""
    here = build_dir.resolve()          # "." has no name; the folder it is has
    parent = here.parent
    if (here.name == "output" and is_buildroot_config(parent / ".config")
            and (parent / "package").is_dir()):
        return parent
    return None


def split_top_level(text: str) -> list[str]:
    """*text* split at the commas outside parentheses, parts stripped."""
    parts: list[str] = []
    depth = 0
    current = ""
    for ch in text:
        depth += ch == "("
        depth -= ch == ")" and depth > 0
        if ch == "," and depth == 0:
            parts.append(current.strip())
            current = ""
        else:
            current += ch
    parts.append(current.strip())
    return [p for p in parts if p]


def show_info_document(info: dict[str, object], buildroot_version: str) -> dict[str, object]:
    """The show-info JSON as the CycloneDX fields the reader takes.

    The same selection as Buildroot's generate-cyclonedx: every package of
    type target or host that is not virtual; host packages carry the bom-ref
    ``host-<name>`` and ``BR_TYPE=host``. Licenses as listed (split at the
    top-level commas), the CPE from ``cpe-id``, every patch as "unofficial"
    with its path. The product is Buildroot with its version, as
    generate-cyclonedx writes without --project-name. Nothing is made up.
    """
    components: list[dict[str, object]] = []
    for ref, entry in info.items():
        if not isinstance(entry, dict) or entry.get("virtual") is True:
            continue
        kind = entry.get("type")
        if kind not in _SHOW_INFO_TYPES:
            continue
        name, version = entry.get("name"), entry.get("version")
        comp: dict[str, object] = {
            "bom-ref": str(ref), "type": "library",
            "name": name if isinstance(name, str) else str(ref),
            "properties": [{"name": "BR_TYPE", "value": kind}],
        }
        if isinstance(version, str) and version:
            comp["version"] = version
        licenses = entry.get("licenses")
        if isinstance(licenses, str) and licenses.strip():
            comp["licenses"] = [{"license": {"name": p}} for p in split_top_level(licenses)]
        cpe = entry.get("cpe-id")
        if isinstance(cpe, str) and cpe:
            comp["cpe"] = cpe
        patches = entry.get("patches")
        if isinstance(patches, list) and patches:
            comp["pedigree"] = {"patches": [
                {"type": "unofficial", "diff": {"url": p}} for p in patches
                if isinstance(p, str)]}
        components.append(comp)
    product: dict[str, object] = {"bom-ref": "buildroot", "name": "buildroot",
                                  "type": "firmware"}
    if buildroot_version:
        product["version"] = buildroot_version
    return {"bomFormat": "CycloneDX", "specVersion": "1.6",
            "metadata": {"component": product}, "components": components}


@dataclass(frozen=True)
class ShowInfoResult:
    """What one ``make show-info`` gave: the JSON object or why there is none."""

    info: dict[str, object] | None
    warning: str


class BuildrootShowInfo:
    """One configured Buildroot build and its ``make show-info``.

    The run is made once per build and state of its .config (the readers ask
    several times during one scan); the results are kept by the class.
    """

    _results: dict[tuple[str, int], ShowInfoResult] = {}

    def __init__(self, make_dir: Path) -> None:
        self.make_dir = make_dir.resolve()
        self.config = self.make_dir / ".config"
        named = _generated_makefile_source(self.make_dir / "Makefile")
        #: the Buildroot tree: the build itself (in-tree) or the one an O= folder names
        self.tree = self.make_dir if named is None else named
        #: where the readers look for Buildroot's SBOM file of this build
        self.legal_info = self.make_dir / ("output/legal-info" if named is None else "legal-info")

    @classmethod
    def forget(cls) -> None:
        """Drop every kept result (tests; a long-running caller)."""
        cls._results.clear()

    def by_hand(self) -> str:
        """The command that writes Buildroot's SBOM where the readers find it."""
        return (f"run `mkdir -p {self.legal_info} && make -s -C {self.make_dir} show-info | "
                f"{self.tree / 'utils' / 'generate-cyclonedx'} > "
                f"{self.legal_info / 'buildroot.cdx.json'}` and scan again")

    def not_run(self) -> str:
        """The warning for a build whose list is not read because make is not run."""
        return (f"Buildroot build in {self.make_dir}: no buildroot.cdx.json and "
                f"`make show-info` not run; {self.by_hand()}")

    def not_built(self) -> str:
        """A warning when the build was not made, or not since .config changed:
        show-info lists the configuration, which is then not what was built."""
        listing = self.make_dir / ("output/build" if self.tree == self.make_dir else "build")
        listing = listing / "packages-file-list.txt"
        if not listing.is_file():
            return (f"Buildroot build in {self.make_dir}: not built (no "
                    "build/packages-file-list.txt); the list is the configuration's")
        if listing.stat().st_mtime < self.config.stat().st_mtime:
            return (f"Buildroot build in {self.make_dir}: .config changed after the last "
                    "build; the list is the configuration's, run make and scan again")
        return ""

    def run(self) -> ShowInfoResult:
        """``make -s show-info`` in the build, once per state of its .config."""
        key = (str(self.make_dir), self.config.stat().st_mtime_ns)
        if key not in self._results:
            self._results[key] = self._run()
        return self._results[key]

    def _run(self) -> ShowInfoResult:
        where = f"Buildroot build in {self.make_dir}"
        make = shutil.which("make")
        if make is None:
            return ShowInfoResult(None, f"{where}: `make` is not installed; {self.by_hand()}")
        env = {k: v for k, v in os.environ.items() if k in _MAKE_ENV_KEYS}
        try:
            done = subprocess.run(  # noqa: S603 (fixed arguments, no shell)
                [make, "-s", "--no-print-directory", "-C", str(self.make_dir), "show-info"],
                stdin=subprocess.DEVNULL, capture_output=True, timeout=SHOW_INFO_TIMEOUT_S,
                env=env, check=False)
        except subprocess.TimeoutExpired:
            return ShowInfoResult(None, f"{where}: `make show-info` took longer than "
                                        f"{SHOW_INFO_TIMEOUT_S} s; {self.by_hand()}")
        except OSError as exc:
            return ShowInfoResult(None, f"{where}: `make show-info` failed ({exc}); "
                                        f"{self.by_hand()}")
        if done.returncode != 0:
            tail = done.stderr.decode("utf-8", "replace").strip().splitlines()[-3:]
            return ShowInfoResult(None, f"{where}: `make show-info` failed (exit "
                                        f"{done.returncode}: {' | '.join(tail)}); "
                                        f"{self.by_hand()}")
        try:
            data = json.loads(done.stdout.decode("utf-8", "replace"))
        except (ValueError, RecursionError) as exc:
            return ShowInfoResult(None, f"{where}: `make show-info` gave no JSON ({exc}); "
                                        f"{self.by_hand()}")
        if not isinstance(data, dict):
            return ShowInfoResult(None, f"{where}: `make show-info` gave no JSON object; "
                                        f"{self.by_hand()}")
        return ShowInfoResult(data, "")
