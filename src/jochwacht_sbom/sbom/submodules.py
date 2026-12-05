"""Git submodules: ``.gitmodules`` and the commit the project pins (#471).

Each submodule is a component. The pinned commit comes from the project's own
git index (``git ls-files --stage``: mode 160000), also when the submodule is
not checked out. Its version is the tag on that commit when the submodule's
own git knows one (a checked-out submodule with its tags); otherwise the
commit itself, as a west project pinned to a commit. Nothing is asked of a
remote: the run stays offline.

jochwacht-sbom only, not shared with the suite.
"""

from __future__ import annotations

import configparser
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, urlparse

from jochwacht_sbom.core.log import get_logger
from jochwacht_sbom.sbom.copied import FILE_VERSION_NOTE

logger = get_logger(__name__)

_GIT_TIMEOUT = 30
_HEX = re.compile(r"\A[0-9a-f]{40}\Z")
#: The version in a release tag: "v2.28.8", "mbedtls-2.28.8", "v1.3.16",
#: lwIP's "STABLE-2_2_0_RELEASE" (measured on every release tag of the five
#: libraries, 05.12.2026). A tag with anything else stays as it is written.
_TAG_VERSION = re.compile(
    r"\A(?:[A-Za-z][A-Za-z0-9]*[-_])*v?(\d+(?:[._]\d+)+)(?:[-_]RELEASE)?\Z")


@dataclass
class Submodule:
    path: str            # relative to the folder of the .gitmodules
    url: str
    commit: str = ""     # "" = not known (no git, not a git work tree)
    tags: tuple[str, ...] = ()


def read_gitmodules(path: Path) -> list[tuple[str, str]]:
    """(path, url) of every submodule in a ``.gitmodules``."""
    parser = configparser.RawConfigParser(strict=False)
    parser.read_string(path.read_text(encoding="utf-8", errors="replace"))
    out: list[tuple[str, str]] = []
    for section in parser.sections():
        if not section.startswith("submodule") or not parser.has_option(section, "path"):
            continue
        sub = parser.get(section, "path").strip().strip("/")
        url = parser.get(section, "url").strip() if parser.has_option(section, "url") else ""
        if sub:
            out.append((sub, url))
    return out


def _git(args: list[str], cwd: Path) -> str | None:
    git = shutil.which("git")
    if git is None:
        return None
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"}
    try:
        res = subprocess.run(  # noqa: S603 - fixed git arguments, no shell
            [git, *args], cwd=cwd, capture_output=True, text=True,
            encoding="utf-8", errors="replace",
            timeout=_GIT_TIMEOUT, env=env, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    return res.stdout if res.returncode == 0 else None


def pinned(folder: Path, subs: list[tuple[str, str]]) -> list[Submodule]:
    """The submodules of *folder*'s ``.gitmodules`` with their pinned commit
    and, where the submodule's own git has them, the tags on that commit."""
    out = [Submodule(p, u) for p, u in subs]
    if not out:
        return out
    staged = _git(["ls-files", "--stage", "-z", "--", *[s.path for s in out]], folder) or ""
    commits: dict[str, str] = {}
    for record in staged.split("\0"):
        meta, _, rel = record.partition("\t")
        fields = meta.split()
        if len(fields) == 3 and fields[0] == "160000" and _HEX.match(fields[1]):
            commits[rel.strip("/")] = fields[1]
    for sub in out:
        sub.commit = commits.get(sub.path, "")
        checked_out = folder / sub.path
        if sub.commit and (checked_out / ".git").exists():
            tags = _git(["tag", "--points-at", sub.commit], checked_out) or ""
            sub.tags = tuple(sorted(t for t in tags.split() if t))
    return out


#: #540 (coordination 05.12.2026): a package manager checked in as a
#: submodule is a tool to build with — by its repository only, never by
#: its folder name (host/owner/repo, lower case)
PACKAGE_MANAGER_REPOS = {"github.com/microsoft/vcpkg": "vcpkg"}
PACKAGE_MANAGER_REASON = ("package manager {name} as a git submodule: a tool to build "
                          "with, not shipped")


def _repository(url: str, folder: Path) -> str:
    """host/owner/repo of a submodule URL, lower case; "" if unknown. A
    relative URL (vowpal_wabbit: ../../microsoft/vcpkg.git) is relative to
    the superproject's own remote, read from its git config, never asked."""
    url = url.strip()
    if url.startswith(("./", "../")):
        base = (_git(["config", "--get", "remote.origin.url"], folder) or "").strip()
        if not base:
            return ""
        base_repo = _repository(base, folder)
        if not base_repo:
            return ""
        parts = base_repo.split("/")
        for step in url.split("/"):
            if step == "..":
                if len(parts) <= 1:
                    return ""
                parts.pop()
            elif step not in ("", "."):
                parts.append(step)
        url = "https://" + "/".join(parts)
    m = re.match(r"^(?:[a-z+]+://)?(?:[^@/]+@)?([^/:]+)[:/]+(.+?)(?:\.git)?/*$", url, re.I)
    return f"{m.group(1)}/{m.group(2)}".lower() if m else ""


def version_of_tag(tag: str) -> str:
    """The version a release tag names, "" when it names none."""
    m = _TAG_VERSION.match(tag)
    return m.group(1).replace("_", ".") if m else ""


def _name_and_purl(url: str, ref: str) -> tuple[str, str]:
    """A GitHub URL gives pkg:github/<owner>/<repo>@<ref> — the purl spec
    takes a git ref there, the tag as written or the commit; any other URL
    only its last part as a generic name — a private host never goes into
    the purl."""
    clean = url.strip()
    if clean.startswith("git@github.com:"):
        clean = "https://github.com/" + clean[len("git@github.com:"):]
    parsed = urlparse(clean)
    parts = [p for p in parsed.path.split("/") if p]
    repo = parts[-1].removesuffix(".git") if parts else clean.rstrip("/").rsplit("/", 1)[-1]
    at = f"@{quote(ref, safe='.+-_~')}" if ref else ""
    if parsed.netloc.lower() in ("github.com", "www.github.com") and len(parts) >= 2:
        owner = parts[-2]
        return repo, f"pkg:github/{quote(owner, safe='')}/{quote(repo, safe='')}{at}"
    return repo, f"pkg:generic/{quote(repo, safe='')}{at}"


def _version_from_files(top: Path, sub_path: str) -> tuple[str, str] | None:
    """(version, "from file …") when the checked-out submodule is a library
    of the list (sbom/data/copied_libraries.yaml) whose files state one."""
    from jochwacht_sbom.sbom import copied

    folder = top / sub_path
    lib = copied.match(folder)
    if lib is None:
        return None
    version, where, _note = copied.read_version(folder, lib)
    if not version:
        return None
    return version, copied.origin(where, sub_path)


def scan_gitmodules(path: Path) -> list[object]:
    """The submodules of a ``.gitmodules`` as components."""
    from jochwacht_sbom.sbom.scanner import Dependency

    deps: list[object] = []
    for sub in pinned(path.parent, read_gitmodules(path)):
        tagged = [(t, version_of_tag(t)) for t in sub.tags]
        # one commit may carry two release tags (mbedtls-2.28.8 and v2.28.8):
        # the plain "v<version>" first, then the others in order
        release = next(((t, v) for t, v in sorted(
            tagged, key=lambda tv: (not tv[0].startswith("v"), tv[0])) if v), None)
        props = {"git-submodule-path": sub.path}
        if sub.commit:
            props["git-commit"] = sub.commit
        if release:
            version = release[1]
            props["git-tag"] = release[0]
            props["version-source"] = "the tag on the pinned commit"
        elif sub.tags:
            version = sub.tags[0]
            props["git-tag"] = sub.tags[0]
            props["version-source"] = "the tag on the pinned commit"
        elif sub.commit and (from_files := _version_from_files(path.parent, sub.path)):
            # #476: checked out, its own files state the version (paho.mqtt.c
            # version.major/minor/patch); the commit stays git-commit
            version, props["version-source"] = from_files
            props["version-note"] = FILE_VERSION_NOTE
        elif sub.commit:
            version = sub.commit
            props["version-source"] = "the pinned commit; no tag on it is known here"
        else:
            version = ""
            # no range: "commit unknown" counted as one in the run's summary
            props["version-source"] = ("the pinned commit is unknown: no git work "
                                       "tree or no git here")
        ref = props.get("git-tag") or sub.commit
        name, purl = _name_and_purl(sub.url, ref)
        dep = Dependency(
            name=name, version=version, ecosystem="github" if purl.startswith(
                "pkg:github/") else "generic",
            purl=purl, properties=props,
        )
        tool = PACKAGE_MANAGER_REPOS.get(_repository(sub.url, path.parent))
        if tool:
            dep.scope = "excluded"
            dep.scope_reason = PACKAGE_MANAGER_REASON.format(name=tool)
        deps.append(dep)
    logger.info("Found %d submodules in %s", len(deps), path)
    return deps
