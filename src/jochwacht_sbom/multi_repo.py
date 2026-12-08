"""One bill for a product built from several repositories (#606).

Decided by the coordination on 07.12.2026 (way B): the repositories are parts
of the product in ``metadata.component.components``, each with its tag,
commit and origin; the product's version is ``--release`` or ``--branch``
(exactly one, as for --send, #630). The components
stay flat in ``components``, each with the property ``jochwacht:repo`` and
the tag and commit of its repository. ``components`` holds no repository:
the service reads only ``components`` and sees the same components as from
the single bills together.

Each repository is read and reported as a run of its own, one after the
other; then the one bill is written, shown or sent as with one repository.
The repository is read as files, like the release label: git is never run.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol
from urllib.parse import urlsplit, urlunsplit

import click

from jochwacht_sbom import diagnosis
from jochwacht_sbom.core.exceptions import JochwachtError
from jochwacht_sbom.payload import CheckStats
from jochwacht_sbom.release_label import git_head, git_tag_on_head

if TYPE_CHECKING:
    from pathlib import Path

    from jochwacht_sbom.payload import CheckComponent

_CONFIG_LIMIT = 1 << 20       # .git/config: never more than 1 MiB
#: a URL with a scheme this tool names; anything else (a local folder,
#: file://) would put a path of the build machine into the bill
_SCHEMES = ("https", "http", "ssh", "git")
#: scp-like ``[user@]host:path``, the form ``git clone`` writes for ssh; a
#: single letter before the colon is a Windows drive, as git reads it
_SCP_LIKE = re.compile(r"^(?:[^@/:\s]+@)?([^@/:\s]{2,}):(?!//)(\S+)$")
_SECTION = re.compile(r'^\s*\[\s*remote\s+"origin"\s*\]\s*$')
_URL_LINE = re.compile(r"^\s*url\s*=\s*(\S+)\s*$")

NO_RELEASE = (
    "Several repositories make one product version: name it with --release "
    "(a release, for example 2.4.0; JOCHWACHT_RELEASE) or --branch (a running "
    "state, for example develop; JOCHWACHT_BRANCH). No bill was written.")
#: --build-dir names one build folder: in several repositories it would count in each
ONE_BUILD_DIR = (
    "--build-dir names the build folder of one repository; with several PATHs each "
    "repository's own build folders are read. No bill was written.")


class Reader(Protocol):
    """One repository's part of the run: read it and report it."""

    def __call__(self, path: Path) -> tuple[list[CheckComponent], CheckStats]: ...


class Printer(Protocol):
    def __call__(self, text: str) -> None: ...


def origin_url(text: str) -> str:
    """The origin of a repository as a URL without what must not leave the
    house: no user or password, no query, no fragment; scp-like
    ``git@host:org/repo.git`` as ``ssh://host/org/repo.git``. A local path
    gives ""."""
    scp = _SCP_LIKE.match(text)
    if scp and "://" not in text:
        return f"ssh://{scp.group(1)}/{scp.group(2).lstrip('/')}"
    try:
        url = urlsplit(text)
        host, port = url.hostname, url.port
    except ValueError:
        return ""
    if url.scheme.lower() not in _SCHEMES or not host:
        return ""
    netloc = f"{host}:{port}" if port else host
    return urlunsplit((url.scheme.lower(), netloc, url.path, "", ""))


def _read_origin(path: Path) -> str:
    """remote.origin.url of ``<path>/.git/config``, read as a file."""
    config = path / ".git" / "config"
    try:
        if config.is_symlink() or not config.is_file() or config.stat().st_size > _CONFIG_LIMIT:
            return ""
        lines = config.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    inside = False
    for line in lines:
        if line.lstrip().startswith("["):
            inside = bool(_SECTION.match(line))
        elif inside and (found := _URL_LINE.match(line)):
            return origin_url(found.group(1))
    return ""


@dataclass
class Repo:
    """A repository of the product: where it is and what state it is in."""

    path: Path
    tags: list[str]
    commit: str
    origin: str
    name: str = ""

    @classmethod
    def read(cls, path: Path) -> Repo:
        tags, _ = git_tag_on_head(path)
        return cls(path=path, tags=tags, commit=git_head(path), origin=_read_origin(path))

    def named(self, stats: CheckStats, number: int, taken: set[str]) -> None:
        """The name in the bill: the origin's repository, else what the
        build or package.json names; never the scanned folder (the upload
        never names it, coordination 14.11.2026)."""
        base = self.origin.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")
        if not base:
            base = ((stats.build_product or ("",))[0]
                    or (stats.root_identity or ("",))[0] or f"repo-{number}")
        name, n = base, 1
        while name in taken:
            n += 1
            name = f"{base}-{n}"
        taken.add(name)
        self.name = name

    @property
    def tag(self) -> str:
        """The tag of the state: only when exactly one tag is on HEAD."""
        return self.tags[0] if len(self.tags) == 1 else ""

    @property
    def state(self) -> str:
        """Its version in the bill: the tag, else the commit, else ""."""
        return self.tag or self.commit

    def part(self) -> dict[str, Any]:
        """Its entry in ``metadata.component.components``."""
        entry: dict[str, Any] = {"type": "application", "bom-ref": f"jochwacht-repo:{self.name}",
                                 "name": self.name}
        if self.state:
            entry["version"] = self.state
        if self.origin:
            entry["externalReferences"] = [{"type": "vcs", "url": self.origin}]
        props = [{"name": f"jochwacht:{key}", "value": value} for key, value in self._marks()]
        if props:
            entry["properties"] = props
        return entry

    def _marks(self) -> list[tuple[str, str]]:
        return [(k, v) for k, v in (("repo-tag", ", ".join(self.tags)),
                                    ("repo-commit", self.commit)) if v]

    def mark(self, components: list[CheckComponent]) -> None:
        """Each component names its repository, its tag and commit."""
        for comp in components:
            comp.properties["repo"] = self.name
            comp.properties.update(self._marks())

    def shown(self) -> str:
        state = self.tag or (self.commit[:12] if self.commit else "no git state read")
        return f"{self.name} ({state})"


@dataclass
class MultiRepoRun:
    """Read every repository, then hand the one bill to the run's end."""

    paths: list[Path]
    read: Reader
    say: Printer
    repos: list[Repo] = field(default_factory=list)
    failed: bool = False

    def check(self, label: str, build_dir: Path | None = None) -> None:
        """Before anything is read: a product version, no folder twice, no
        single build folder for all of them."""
        if not label:
            raise JochwachtError(NO_RELEASE, exit_code=1)
        if build_dir is not None:
            raise JochwachtError(ONE_BUILD_DIR, exit_code=1)
        resolved = [p.resolve() for p in self.paths]
        for i, a in enumerate(resolved):
            for b in resolved[i + 1:]:
                if a == b or a in b.parents or b in a.parents:
                    raise JochwachtError(
                        f"{a.name}/ and {b.name}/ are the same folder or one holds the other: "
                        f"its files would be read twice. Name each repository once. No bill "
                        f"was written.", exit_code=1)

    def collect(self) -> tuple[list[CheckComponent], CheckStats]:
        """Each repository as a run of its own; its closing lines follow it."""
        everything: list[CheckComponent] = []
        phases: set[str] = set()
        taken: set[str] = set()
        parent = click.get_current_context()
        for number, path in enumerate(self.paths, start=1):
            self.say(f"\n[bold]Repository {number} of {len(self.paths)}[/bold]")
            with click.Context(parent.command, parent=parent):
                components, stats = self.read(path)
                self.failed = self.failed or bool(diagnosis.failures())
            repo = Repo.read(path)
            repo.named(stats, number, taken)
            repo.mark(components)
            self.repos.append(repo)
            everything.extend(components)
            phases.add(stats.lifecycle or "design")
        self.say("\n[bold]One bill for "
                 f"{len(self.repos)} repositories[/bold]: "
                 + ", ".join(r.shown() for r in self.repos)
                 + f"; {len(everything)} components, each with jochwacht:repo.")
        for repo in self.repos:
            if not repo.commit:
                self.say(f"[yellow]{repo.name}:[/yellow] no git repository read in its "
                         "folder: its tag and commit are not in the bill.")
        stats = CheckStats(lifecycle="build" if phases == {"build"} else "design",
                           repo_parts=[r.part() for r in self.repos])
        return everything, stats
