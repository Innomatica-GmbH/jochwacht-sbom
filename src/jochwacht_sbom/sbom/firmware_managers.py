"""ESP-IDF component manager, PlatformIO and Arduino library files (#473).

- ``idf_component.yml``: ``dependencies`` — registry components
  (``namespace/name``, a name alone is ``espressif/<name>``), git sources, and
  ``idf`` itself, the framework the firmware is built on (component
  ``esp-idf``, property ``platform``). A local ``path`` is the project's own
  code and no component.
- ``dependencies.lock``: what the component manager resolved for the whole
  project. Where it exists, it wins over every ``idf_component.yml`` in its
  folder and below.
- ``platformio.ini``: ``lib_deps`` of every section (``owner/Name @ spec``,
  ``Name``, a git or archive URL, ``name=URL``); ``${...}`` references and
  local packages (``symlink://``, ``file://``) are left out.
- ``library.json`` (PlatformIO library): ``dependencies``, as a mapping or a
  list.
- ``library.properties`` (Arduino library): ``depends=``, ``Name`` or
  ``Name (>=1.2)``.

``name`` and ``version`` at the top of these files describe the project or
library itself, never a component of it.

A version without an operator is exact (ESP: "the clause 1.2.3 is
equivalent to ==1.2.3"; PlatformIO: "1.2.3 - an exact version number"; an
Arduino ``(=1.2.3)``): it is the version. Anything else (``^0.4.91``,
``>=5.0``, ``*``) is a declared range: the version stays unresolved. An ESP
revision (``0.1.0~2``: two downstream-only revisions of upstream 0.1.0) is
not part of the version; it travels as ``idf-component-revision``.

Purl: ``pkg:generic/<namespace>/<name>@<version>`` for the ESP registry and
the PlatformIO registry (neither has a purl type), ``pkg:generic/<name>``
for an Arduino library, ``pkg:github/<owner>/<repo>@<ref>`` for a GitHub
source. Offline only.
"""

from __future__ import annotations

import configparser
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

import yaml

from jochwacht_sbom.core import tree
from jochwacht_sbom.core.log import get_logger
from jochwacht_sbom.core.revisions import is_pinned_revision
from jochwacht_sbom.sbom.scanner import Dependency, _not_understood, is_version_range

logger = get_logger(__name__)

__all__ = [
    "read_idf_lock",
    "read_idf_manifest",
    "read_library_json",
    "read_library_properties",
    "read_platformio_ini",
]

_EXACT_PREFIX = re.compile(r"^==?\s*")
_IDF_PLATFORM = {"platform": "esp-idf"}


def _exact(spec: str) -> str:
    """The version an exact specification names, else ""."""
    spec = spec.strip()
    bare = _EXACT_PREFIX.sub("", spec)
    if not bare or bare == "*" or is_version_range(bare) or bare.startswith("!"):
        return ""
    return bare


def _purl(namespace: str, name: str, version: str) -> str:
    path = "/".join(quote(p, safe="") for p in (namespace, name) if p)
    return f"pkg:generic/{path}" + (f"@{quote(version, safe='.+-_~')}" if version else "")


def _registry(ecosystem: str, full: str, spec: str, *,
              default_namespace: str = "") -> Dependency:
    """A registry component ``namespace/name`` with its specification."""
    namespace, _, name = full.strip().rpartition("/")
    namespace = namespace or default_namespace
    version = _exact(spec)
    declared = "" if version or not spec.strip() else spec.strip()
    return Dependency(
        name=name, version=version, ecosystem=ecosystem,
        purl=_purl(namespace, name, version),
        declared_range=declared,
        source_kind="manifest" if declared else "",
    )


def _git(ecosystem: str, url: str, ref: str, name: str = "", *,
         tag: bool = False) -> Dependency:
    """A component fetched from git: a tag or commit is its version, a
    branch is named ``branch:<name>``, no ref says nothing. *tag*: the URL
    says the ref is a tag (``refs/tags/``, a release download)."""
    parts = urlsplit(url)
    repo = parts.path.rstrip("/").removesuffix(".git")
    name = name or repo.rsplit("/", 1)[-1]
    pinned = bool(ref) and (tag or is_pinned_revision(ref))
    version = ref.removeprefix("v") if pinned and re.match(r"v\d", ref) else (ref if pinned else "")
    if parts.netloc.lower() == "github.com" and repo.count("/") == 2:
        owner, project = repo.strip("/").split("/")
        purl = f"pkg:github/{quote(owner, safe='')}/{quote(project, safe='')}" \
            + (f"@{quote(ref, safe='.+-_~')}" if pinned else "")
    else:
        purl = _purl("", name, version)
    return Dependency(name=name, version=version, ecosystem=ecosystem, purl=purl,
                      declared_range=f"branch:{ref}" if ref and not pinned else "")


def _esp_idf(spec: str, version: str = "") -> Dependency:
    declared = "" if version else spec.strip()
    if not version:
        version = _exact(spec)
        declared = "" if version else declared
    return Dependency(
        name="esp-idf", version=version, ecosystem="esp-idf",
        purl="pkg:github/espressif/esp-idf" + (f"@v{version}" if version else ""),
        declared_range=declared, source_kind="manifest" if declared else "",
        properties=dict(_IDF_PLATFORM),
    )


# -- ESP-IDF -----------------------------------------------------------------

#: #524: dependencies.lock's component_hash, kept as jochwacht:idf-component-hash
IDF_HASH_PROPERTY = "idf-component-hash"
_SHA256 = re.compile(r"[0-9a-fA-F]{64}")

def _yaml(path: Path) -> Any:
    # BaseLoader: every scalar stays the text that was written ("9.10" is
    # no float 9.1)
    return yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)  # noqa: S506


def _locked_above(path: Path, root: Path | None) -> bool:
    """Whether a component-manager lock covers *path*: a dependencies.lock
    in its folder or one above, inside the scanned folder."""
    folder = path.resolve().parent
    stop = root.resolve() if root is not None else folder
    for candidate in (folder, *folder.parents):
        if (candidate / "dependencies.lock").is_file():
            return True
        if candidate == stop:
            break
    return False


def read_idf_manifest(path: Path, root: Path | None = None) -> list[Dependency]:
    """The dependencies of an ``idf_component.yml``; none where a
    ``dependencies.lock`` covers it (the lock is read instead)."""
    if _locked_above(path, root):
        logger.info("%s: the dependencies.lock above it is read", path)
        return []
    try:
        data = _yaml(path)
    except (OSError, UnicodeDecodeError, yaml.YAMLError, RecursionError) as exc:
        _not_understood(path, exc)
        return []
    deps_map = data.get("dependencies") if isinstance(data, dict) else None
    if deps_map is None:
        return []
    if not isinstance(deps_map, dict):
        _not_understood(path, "dependencies is no mapping")
        return []
    out: list[Dependency] = []
    for raw_name, spec in deps_map.items():
        name = str(raw_name).strip()
        entry = spec if isinstance(spec, dict) else {"version": spec}
        version_spec = entry.get("version")
        version_spec = version_spec if isinstance(version_spec, str) else ""
        if name == "idf":
            out.append(_esp_idf(version_spec))
        elif entry.get("path") or entry.get("override_path"):
            continue                    # the project's own code
        elif isinstance(entry.get("git"), str):
            out.append(_git("esp-idf", entry["git"], version_spec,
                            name=name.rpartition("/")[2]))
        else:
            out.append(_registry("esp-idf", name, version_spec, default_namespace="espressif"))
        if name != "idf":
            condition = _idf_condition(entry)
            if condition:
                out[-1].scope, out[-1].condition = "optional", condition
    logger.info("Found %d components in %s", len(out), path)
    return out


def _idf_condition(entry: dict[str, Any]) -> str:
    """When a manifest entry is used at all (#520): ``rules`` (every
    ``if`` must hold: target in [esp32p4]), ``matches`` (the first ``if``
    that holds picks the version) and ``require: no`` (downloaded, not
    added to the component's requirements). "" when it always is."""
    parts: list[str] = []
    rules = entry.get("rules")
    for rule in rules if isinstance(rules, list) else []:
        if isinstance(rule, dict) and isinstance(rule.get("if"), str):
            parts.append(f"if: {rule['if'].strip()}")
    matches = entry.get("matches")
    alternatives = [
        f"{m['if'].strip()}" + (f" → {m['version']}" if isinstance(m.get("version"), str) else "")
        for m in (matches if isinstance(matches, list) else [])
        if isinstance(m, dict) and isinstance(m.get("if"), str)]
    if alternatives:
        parts.append("matches: " + " | ".join(alternatives))
    if str(entry.get("require", "")).strip().lower() in ("no", "false"):
        parts.append("require: no")
    return "; ".join(parts)


def read_idf_lock(path: Path) -> list[Dependency]:
    """What the ESP-IDF component manager resolved (``dependencies.lock``).
    A file of that name with another form is no component-manager lock and
    is left alone."""
    try:
        data = _yaml(path)
    except (OSError, UnicodeDecodeError, yaml.YAMLError, RecursionError) as exc:
        _not_understood(path, exc)
        return []
    if not isinstance(data, dict) or not ({"manifest_hash", "direct_dependencies"} & set(data)):
        return []
    deps_map = data.get("dependencies") or {}
    if not isinstance(deps_map, dict):
        _not_understood(path, "dependencies is no mapping")
        return []
    out: list[Dependency] = []
    for raw_name, entry in deps_map.items():
        if not isinstance(entry, dict):
            continue
        before = len(out)
        name = str(raw_name).strip()
        version = entry.get("version") if isinstance(entry.get("version"), str) else ""
        source = entry.get("source") if isinstance(entry.get("source"), dict) else {}
        kind = source.get("type", "")
        if kind == "idf" or name == "idf":
            out.append(_esp_idf("", version))
        elif kind == "local":
            continue                    # the project's own code
        elif kind == "git" and isinstance(source.get("git"), str):
            out.append(_git("esp-idf", source["git"], version, name=name.rpartition("/")[2]))
        else:
            # "0.1.0~2": upstream 0.1.0, downstream revision 2 (the "~"
            # would read as a range)
            upstream, _, revision = version.partition("~")
            dep = _registry("esp-idf", name, upstream, default_namespace="espressif")
            if dep.version and revision and revision != "0":
                dep.properties["idf-component-revision"] = revision
            out.append(dep)
        digest = entry.get("component_hash")
        if len(out) > before and isinstance(digest, str) and _SHA256.fullmatch(digest):
            # #524: the component manager's hash over the component's files,
            # no checksum of a file: its own property, never a CycloneDX hash
            out[-1].properties[IDF_HASH_PROPERTY] = digest.lower()
    logger.info("Found %d components in %s", len(out), path)
    return out


# -- PlatformIO and Arduino ---------------------------------------------------

#: A GitHub download of a repository at a ref (#A, 05.12.2026): the archive
#: of a tag, a branch or a commit, or an asset of a release (its tag).
_GITHUB_ARCHIVE = re.compile(
    r"^https?://(?:www\.)?github\.com/(?P<owner>[^/]+)/(?P<repo>[^/]+)/"
    r"(?:archive/(?:refs/(?P<kind>tags|heads)/)?(?P<ref>.+?)\.(?:zip|tar\.gz|tgz)"
    r"|releases/download/(?P<release>[^/]+)/[^/]+)$")

#: GitLab's archive of a repository at a ref: …/<group>/<repo>/-/archive/<ref>/<file>
_GITLAB_ARCHIVE = re.compile(
    r"^https?://gitlab\.com/(?P<path>[^-][^?#]*?)/-/archive/(?P<ref>[^/]+)/[^/]+$")


def _archive(url: str, name: str) -> Dependency:
    """A ``lib_deps`` or ``platform`` archive URL. Its file name is no name:
    ``…/archive/refs/tags/2.0.6.zip`` of two repositories is the same file
    name, and as a name it merged two libraries into one (meshtastic)."""
    gh = _GITHUB_ARCHIVE.match(url)
    if gh:
        repo = f"https://github.com/{gh['owner']}/{gh['repo']}"
        if gh["release"]:
            return _git("platformio", repo, gh["release"], name=name, tag=True)
        if gh["kind"] == "heads":                    # a branch, even one named 1.0
            return Dependency(name=name or gh["repo"], version="", ecosystem="platformio",
                              purl=f"pkg:github/{quote(gh['owner'], safe='')}/"
                                   f"{quote(gh['repo'], safe='')}",
                              declared_range=f"branch:{gh['ref']}")
        return _git("platformio", repo, gh["ref"], name=name, tag=gh["kind"] == "tags")
    gl = _GITLAB_ARCHIVE.match(url)
    if gl:
        ref, pinned = gl["ref"], is_pinned_revision(gl["ref"])
        repo = gl["path"].rsplit("/", 1)[-1]
        return Dependency(
            name=name or repo, version=ref.removeprefix("v") if pinned and re.match(r"v\d", ref)
            else (ref if pinned else ""), ecosystem="platformio",
            purl="pkg:gitlab/" + "/".join(quote(x, safe="") for x in gl["path"].split("/"))
                 + (f"@{quote(ref, safe='.+-_~')}" if pinned else ""),
            declared_range="" if pinned else f"branch:{ref}")
    # another host: the URL itself tells it apart (purl download_url)
    archive = urlsplit(url).path.rsplit("/", 1)[-1]
    purl = _purl("", name or archive, "") + "?download_url=" + quote(url, safe="")
    return Dependency(name=name or archive, version="", ecosystem="platformio", purl=purl)

def _pio_entry(entry: str) -> Dependency | None:
    """One ``lib_deps`` entry or one ``library.json`` dependency."""
    entry = entry.strip()
    if not entry or "${" in entry or entry.startswith(("symlink://", "file://")):
        return None
    named, sep, url = entry.partition("=")
    if sep and "://" in url and "://" not in named:
        name, entry = named.strip(), url.strip()
    else:
        name = ""
    if "://" in entry or entry.startswith("git@"):
        url, _, ref = entry.partition("#")
        if not ref and re.search(r"\.(zip|tar\.gz|tgz)$|/releases/download/", url):
            return _archive(url, name)
        if url.endswith(".git") or "github.com" in url or url.startswith("git@") or ref:
            if url.startswith("git@"):
                url = "https://" + url[4:].replace(":", "/", 1)
            return _git("platformio", url, ref.strip(), name=name)
        return _archive(url, name)
    full, _, spec = entry.partition("@")
    if not full.strip():
        return None
    # #527 (d): PlatformIO 6 writes owner/type/name (lewisxhe/library/XPowersLib);
    # the package is owner/name
    full = _PIO_TYPED.sub(r"\1/", full.strip())
    return _registry("platformio", full, spec)


_PIO_TYPED = re.compile(r"^([^/\s]+)/(?:library|platform|tool)/(?=[^/]+$)")


def _bare_registry(entry: str) -> bool:
    """#527: a lib_deps registry entry without its owner (``Servo``)."""
    entry = entry.strip()
    if not entry or entry.startswith(("#", ";", "git@")) or "://" in entry or "${" in entry:
        return False
    return "/" not in entry.partition("@")[0]


def _pio_parser(path: Path) -> configparser.ConfigParser | None:
    parser = configparser.ConfigParser(interpolation=None, strict=False,
                                       inline_comment_prefixes=(";",))
    try:
        parser.read_string(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, configparser.Error) as exc:
        _not_understood(path, exc)
        return None
    return parser


def _extra_configs(path: Path, parser: configparser.ConfigParser, *,
                   quiet: bool = False) -> list[Path]:
    """The files ``[platformio] extra_configs`` adds to *path* (#518), globs
    expanded, in their folder and below only. Marlin keeps every
    ``lib_deps`` there (ini/*.ini); unread, the run said no third-party
    package was declared."""
    folder = path.parent.resolve()
    out: list[Path] = []
    for pattern in parser.get("platformio", "extra_configs", fallback="").replace(
            ",", "\n").splitlines():
        pattern = pattern.strip()
        if not pattern or pattern.startswith(("#", ";")):
            continue
        if Path(pattern).is_absolute() or ".." in Path(pattern).parts or "${" in pattern:
            if not quiet:
                _not_understood(path, f"extra_configs {pattern}: outside its folder, not read")
            continue
        matched = [found for found in sorted(path.parent.glob(pattern))
                   if found.is_file() and found.resolve().is_relative_to(folder)
                   and found.resolve() != path.resolve()]
        if not matched and not quiet:
            # #542: named; PlatformIO reads nothing either, so the boards
            # resolve as it resolves them
            tree.note_pio_extra_missing(path, pattern)
        out.extend(matched)
    return out


def _extra_configs_missing(path: Path, parser: configparser.ConfigParser) -> list[str]:
    """#542: the extra_configs patterns inside the folder that match no file."""
    out: list[str] = []
    for pattern in parser.get("platformio", "extra_configs", fallback="").replace(
            ",", "\n").splitlines():
        pattern = pattern.strip()
        if not pattern or pattern.startswith(("#", ";")) or Path(pattern).is_absolute() \
                or ".." in Path(pattern).parts or "${" in pattern:
            continue
        if not any(f.is_file() and f.resolve() != path.resolve()
                   for f in path.parent.glob(pattern)):
            out.append(pattern)
    return out


#: #522: what the bill says of a PlatformIO platform
PLATFORM_REASON = ("PlatformIO platform: the framework it brings (its platform.json) "
                   "is not read")
#: #522: a platform package that builds, not ships (toolchain-gccarmnoneeabi)
_PIO_TOOL = re.compile(r"(?:^|/)(?:toolchain|tool)-")
PLATFORM_TOOL_REASON = "PlatformIO platform package: a tool to build with, not shipped"


def _pio_platform(value: str, *, package: bool) -> Dependency | None:
    """One ``platform`` value or one ``platform_packages`` entry (#522):
    ``platformio/nordicnrf52@11.1.0``, ``atmelavr`` (the registry's
    platformio/atmelavr), a git or archive URL,
    ``framework-arduinopico @ https://…`` (a package from a URL)."""
    value = value.strip()
    if not value or "${" in value or value.startswith(("#", "symlink://", "file://")):
        return None
    if "://" in value or value.startswith("git@"):
        named, sep, url = value.partition("@")
        if sep and "://" in url and "://" not in named and not named.startswith("git"):
            # the package's name without its owner (platformio/framework-…)
            dep = _pio_entry(f"{named.strip().rpartition('/')[2]}={url.strip()}")
        else:
            dep = _pio_entry(value)
    else:
        full, _, spec = value.partition("@")
        dep = _registry("platformio", full, spec, default_namespace="platformio")
    if dep is None:
        return None
    if package:
        if _PIO_TOOL.search(value.partition("@")[0].strip()):
            dep.scope, dep.scope_reason = "excluded", PLATFORM_TOOL_REASON
    else:
        dep.properties["platform"] = "platformio"
        dep.properties["not-resolved-reason"] = PLATFORM_REASON
    return dep


def _per_board(dep: Dependency, sections: set[str]) -> None:
    """#523: what stands only in [env:<board>] sections is built for those
    boards only: optional, every board its own condition (coordination
    05.12.2026: one jochwacht:condition per board, nothing shortened; the
    list conditions). What stands in [env] (every board) or in
    another section (a base the boards extend, not resolved here) stays as
    it is; so does what does not ship."""
    if dep.scope == "excluded" or not all(s.startswith("env:") for s in sections):
        return
    dep.conditions = sorted(sections)
    dep.scope, dep.condition = "optional", ", ".join(dep.conditions)


class _UnresolvedError(Exception):
    """A value of platformio.ini this reader does not resolve statically."""


#: ${section.option}, as PlatformIO's ProjectConfigBase.VARTPL_RE
_PIO_VAR = re.compile(r"\$\{(?:([^\.\}\()]+)\.)?([^\}]+)\}")
_PIO_MAX_STEPS = 10_000


class _PioConfig:
    """platformio.ini and its extra_configs as PlatformIO resolves them
    (#532), read only: a later file sets an option anew; an option of
    [env:X] comes from X, then what it extends — the last named first,
    each with its own extends — then [env]; ${section.option} and
    ${this.option} are followed. ${sysenv.*} (the environment), a cycle and
    a section or option that is not there are not resolved: _UnresolvedError.
    Model: platformio-core project/config.py (walk_options, getraw,
    _re_interpolation_handler)."""

    def __init__(self, configs: list[configparser.ConfigParser], *,
                 complete: bool = True) -> None:
        #: every extra_configs file read: a section that is not there is not
        #: there (PlatformIO skips it); else it may stand in an unread one
        self.complete = complete
        self.raw: dict[str, dict[str, str]] = {}
        for config in configs:
            for section in config.sections():
                self.raw.setdefault(section, {}).update(
                    {k: v for k, v in config.items(section)})

    def walk(self, root: str) -> list[str]:
        queue: list[tuple[str, tuple[str, ...]]] = [("env", ()), (root, ())] \
            if root.startswith("env:") else [(root, ())]
        order: list[str] = []
        while queue:
            if len(order) > _PIO_MAX_STEPS:
                raise _UnresolvedError(f"[{root}]: extends too deep")
            section, chain = queue.pop()
            if section in chain:
                raise _UnresolvedError(f"[{root}]: extends cycle "
                                  f"{' → '.join((*chain, section))}")
            order.append(section)
            if section not in self.raw:
                if section != "env" and not self.complete:
                    raise _UnresolvedError(f"[{root}]: extends [{section}], which may "
                                           f"stand in an extra_configs file not read")
                continue                     # as PlatformIO: skipped
            extends = self.raw[section].get("extends", "")
            queue.extend((name, (*chain, section)) for name in _multi(extends))
        return order

    def get(self, section: str, option: str, *, depth: int = 0) -> str | None:
        # configparser keeps option names lower-case and so looks them up
        # (OpenMQTTGateway: ${libraries.rfWeatherStation})
        option = option.lower()
        for name in self.walk(section):
            if option in self.raw.get(name, {}):
                return self.expand(self.raw[name][option], section, depth=depth)
        return None

    def expand(self, value: str, section: str, *, depth: int = 0) -> str:
        if "${" not in value:
            return value
        if depth > 50:
            raise _UnresolvedError(f"[{section}]: ${{…}} nested too deep")

        def one(match: re.Match[str]) -> str:
            ref, option = match.group(1), match.group(2)
            if ref is None:
                return match.group(0)            # a built-in or SCons variable
            if ref == "sysenv":
                raise _UnresolvedError(f"[{section}]: ${{sysenv.{option}}} is the environment")
            target = section if ref == "this" else ref
            if ref == "this" and option == "__env__":
                return section[4:] if section.startswith("env:") else match.group(0)
            found = self.get(target, option, depth=depth + 1)
            if found is None:
                raise _UnresolvedError(f"[{section}]: ${{{ref}.{option}}}, no such option")
            return found

        return _PIO_VAR.sub(one, value)


def _multi(value: str) -> list[str]:
    """PlatformIO's parse_multi_values: lines, or ", " in one line."""
    items = value.split("\n" if "\n" in value else ", ")
    out = []
    for item in items:
        item = item.strip()
        if not item or item.startswith((";", "#")):
            continue
        out.append(re.sub(r"\s+;.*$", "", item).strip())
    return out


#: #532: an option resolved per board
_PIO_PER_BOARD = ("lib_deps", "platform", "platform_packages")
#: #532: what stands in a section no board's configuration reaches
#: (coordination 05.12.2026: excluded, not shipped, not checked)
PIO_NO_BOARD_REASON = "platformio: used by no build environment"


#: a library in a value of Marlin's [features] or custom_marlin.* (#518)
_FEATURE_LIBRARY = re.compile(r"@|=\s*https?://")


def _pio_option(option: str, value: str, bare: set[str] | None = None) -> list[Dependency]:
    """The entries of one lib_deps / platform / platform_packages value;
    *bare* collects the keys of registry libraries named without owner."""
    out: list[Dependency] = []
    for line in value.replace(",", "\n").splitlines():
        if option == "lib_deps":
            dep = _pio_entry(line)
            if dep is not None and bare is not None and _bare_registry(line):
                bare.add(dep.purl or dep.name)
        else:   # #522: the platform and its packages (frameworks, toolchains)
            dep = _pio_platform(line.split(" #")[0], package=option == "platform_packages")
        if dep is not None:
            out.append(dep)
    return out


#: #527 (c): a registry library named without owner, not resolved
PIO_BARE_REASON = ("registry name without owner: PlatformIO takes a library of the "
                   "framework of that name first, else a registry library")


def _owner_from_piopm(project: Path, name: str, board: str) -> str:
    """#527 (b): the owner the project's own install state names for *name*
    in *board* (.pio/libdeps/<env>/<lib>/.piopm, as PlatformIO writes it);
    "" without one. Marlin's LPC boards take the framework's Servo: no
    .piopm, no owner."""
    folder = project / ".pio" / "libdeps" / board.removeprefix("env:")
    for meta in sorted(folder.glob("*/.piopm")) if folder.is_dir() else []:
        try:
            data = json.loads(meta.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            continue
        spec = data.get("spec") if isinstance(data, dict) else None
        if (isinstance(spec, dict) and data.get("type") == "library"
                and str(spec.get("name", "")).lower() == name.lower()
                and isinstance(spec.get("owner"), str) and spec["owner"]):
            return str(spec["owner"])
    return ""


def _bare_names(project: Path, out: list[Dependency], seen: dict[str, Dependency],
                bare: set[str], built: dict[str, set[str]] | None) -> None:
    """#527: a library named without owner is owner/name in the boards
    whose install state says so (b), one entry with what names it so
    already; in the other boards it stays, with the reason and the
    owner/name of the project it may be (c). Never by name alone, never
    from the network."""
    reached: dict[str, set[str]] = built if built is not None else {}
    for key in [k for k in bare if k in seen]:
        dep = seen[key]
        reach = reached.get(key, set())
        by_owner: dict[str, set[str]] = {}
        for board in sorted(reach):
            owner = _owner_from_piopm(project, dep.name, board)
            if owner:
                by_owner.setdefault(owner, set()).add(board)
        for owner, boards in by_owner.items():
            purl = _purl(owner, dep.name, dep.version)
            twin = next((d for d in seen.values() if d.purl == purl), None)
            if twin is None:
                twin = dep.model_copy(deep=True)
                twin.purl = twin_key = purl
                seen[twin_key] = twin
                out.insert(out.index(dep) + 1, twin)
            twin.properties["registry-owner-from"] = ".pio/libdeps (.piopm)"
            twin.declared_range = twin.declared_range or dep.declared_range
            reached[purl] = reached.get(purl, set()) | boards
            reached[key] = reached[key] - boards
        if by_owner and not reached.get(key):            # every board resolved
            out.remove(dep)
            del seen[key]
            continue
        maybe = sorted({d.purl.removeprefix("pkg:generic/").split("@")[0].replace("%20", " ")
                        for d in seen.values() if d is not dep and d.name == dep.name
                        and d.purl.startswith("pkg:generic/") and "/" in
                        d.purl.removeprefix("pkg:generic/").split("@")[0]})
        dep.properties["not-resolved-reason"] = PIO_BARE_REASON + (
            f"; may be {', '.join(maybe)}" if maybe else "")


def _resolve_boards(path: Path, configs: list[configparser.ConfigParser],
                    boards: set[str], seen: dict[str, Dependency],
                    sections_of: dict[str, set[str]], take: Any,
                    option_of: dict[str, str], *, complete: bool,
                    out: list[Dependency], bare: set[str]) -> None:
    """#532: which board builds what, extends and ${…} followed as
    PlatformIO does. What all boards build stays; what some build is
    optional with one condition per board (#523); what none reaches is
    excluded with the reason. An option not resolved for one board keeps
    #523's reading for its entries (by the sections they stand in) and is
    named."""
    pio = _PioConfig(configs, complete=complete)
    built: dict[str, set[str]] = {}
    unresolved: dict[str, list[str]] = {}
    for board in sorted(boards):
        for option in _PIO_PER_BOARD:
            try:
                value = pio.get(board, option) or ""
            except _UnresolvedError as exc:
                unresolved.setdefault(option, []).append(str(exc))
                continue
            for dep in _pio_option(option, value, bare):
                key = dep.purl or dep.name
                if key not in seen:
                    take(dep, board)
                    option_of.setdefault(key, option)
                built.setdefault(key, set()).add(board)
    for option, why in unresolved.items():
        _not_understood(path, f"{option} of {len(why)} board(s) not resolved ({why[0]}"
                              f"{' …' if len(why) > 1 else ''}), their entries stay as "
                              f"declared")
    _bare_names(path.parent, out, seen, bare, built)       # #527
    for key, dep in seen.items():
        if dep.scope == "excluded":
            continue
        if option_of.get(key) in unresolved:
            if len(boards) > 1:
                _per_board(dep, sections_of[key])
            continue
        reach = built.get(key, set())
        if reach == boards:
            continue
        if not reach:
            dep.scope, dep.scope_reason = "excluded", PIO_NO_BOARD_REASON
            continue
        dep.conditions = sorted(reach)
        dep.scope, dep.condition = "optional", ", ".join(dep.conditions)


def _no_board(path: Path, configs: list[configparser.ConfigParser], *, complete: bool,
              seen: dict[str, Dependency], take: Any, option_of: dict[str, str],
              bare: set[str]) -> None:
    """#542: without a board, the entries of each section with ${…} expanded
    in that section (OpenMQTTGateway's root file alone: ${libraries.*});
    what stays unresolved is named."""
    pio = _PioConfig(configs, complete=complete)
    unresolved: list[str] = []
    for section, options in pio.raw.items():
        for option in _PIO_PER_BOARD:
            value = options.get(option, "")
            if "${" not in value:
                continue                     # taken as it stands already
            try:
                value = pio.expand(value, section)
            except _UnresolvedError as exc:
                unresolved.append(str(exc))
                continue
            for dep in _pio_option(option, value, bare):
                key = dep.purl or dep.name
                if key not in seen:
                    take(dep, section)
                    option_of.setdefault(key, option)
    if unresolved:
        _not_understood(path, f"{len(unresolved)} option(s) not resolved ({unresolved[0]}"
                              f"{' …' if len(unresolved) > 1 else ''}), their entries are "
                              f"not in the bill")


def _extra_configs_all_inside(parser: configparser.ConfigParser) -> bool:
    """Whether no extra_configs pattern was left out as outside (#518)."""
    for pattern in parser.get("platformio", "extra_configs", fallback="").replace(
            ",", "\n").splitlines():
        pattern = pattern.strip()
        if pattern and not pattern.startswith(("#", ";")) and (
                Path(pattern).is_absolute() or ".." in Path(pattern).parts
                or "${" in pattern):
            return False
    return True


def _read_with_project_above(path: Path, root: Path | None) -> Path | None:
    """#532: the platformio.ini above *path*, inside *root*, whose
    extra_configs take *path* in (meshtastic: variants/*/*/platformio.ini).
    Alone, *path* lacks the sections its boards extend."""
    if root is None:
        return None
    me, top = path.resolve(), root.resolve()
    for folder in me.parent.parents:
        if not folder.is_relative_to(top):
            return None
        above = folder / "platformio.ini"
        if above.is_file() and me in _taken_in(above):
            return above
    return None


#: #532: the extra_configs files of a platformio.ini, by its path and state
#: (meshtastic: 206 variant files ask the same root; read once, not 206 times)
_TAKEN_IN: dict[tuple[str, int, int], frozenset[Path]] = {}


def _taken_in(path: Path) -> frozenset[Path]:
    try:
        st = path.stat()
    except OSError:
        return frozenset()
    key = (str(path.resolve()), st.st_mtime_ns, st.st_size)
    if key not in _TAKEN_IN:
        if len(_TAKEN_IN) > 256:
            _TAKEN_IN.clear()
        parser = _pio_parser(path)
        _TAKEN_IN[key] = frozenset() if parser is None else frozenset(
            f.resolve() for f in _extra_configs(path, parser, quiet=True))
    return _TAKEN_IN[key]


def read_platformio_ini(path: Path, root: Path | None = None) -> list[Dependency]:
    """``lib_deps`` of every section of a ``platformio.ini`` and of the files
    its ``extra_configs`` add (#518)."""
    above = _read_with_project_above(path, root)
    if above is not None:
        logger.info("%s is read with %s (extra_configs)", path, above)
        return []
    parser = _pio_parser(path)
    if parser is None:
        return []
    out: list[Dependency] = []
    seen: dict[str, Dependency] = {}
    sections_of: dict[str, set[str]] = {}       # #523: where each one stands
    option_of: dict[str, str] = {}              # #532: lib_deps, platform …
    bare: set[str] = set()                      # #527: registry names without owner
    boards: set[str] = set()

    def take(dep: Dependency | None, section: str) -> None:
        if dep is None:
            return
        key = dep.purl or dep.name
        if key not in seen:
            seen[key] = dep
            out.append(dep)
        elif dep.declared_range and not seen[key].declared_range:
            # #522: Marlin's atmelavr and atmelavr@~4.0.1, one purl: the
            # range one of them states stays
            seen[key].declared_range = dep.declared_range
        sections_of.setdefault(key, set()).add(section)

    configs: list[configparser.ConfigParser] = []
    complete = _extra_configs_all_inside(parser)
    for source, config in [(path, parser), *(
            (f, _pio_parser(f)) for f in _extra_configs(path, parser))]:
        if config is None:
            complete = False
            continue
        configs.append(config)
        for section in config.sections():
            if section.startswith("env:"):
                boards.add(section)
            for option in _PIO_PER_BOARD:
                for dep in _pio_option(option, config.get(section, option, fallback=""),
                                       bare):
                    take(dep, section)
                    option_of.setdefault(dep.purl or dep.name, option)
        # Marlin: [features] and custom_marlin.<OPTION> map an option of the
        # firmware's configuration to libraries; a pre: script picks them
        picked = sum(1 for section in config.sections()
                     for key, v in config.items(section)
                     if (section == "features" or key.startswith("custom_"))
                     and _FEATURE_LIBRARY.search(v))
        if picked:
            _not_understood(source, f"{picked} {'entry' if picked == 1 else 'entries'} "
                                    "([features], custom_*) name libraries a build script "
                                    "picks per configuration, not read")
    if boards:
        _resolve_boards(path, configs, boards, seen, sections_of, take, option_of,
                        complete=complete, out=out, bare=bare)
    else:
        _no_board(path, configs, complete=complete, seen=seen, take=take,
                  option_of=option_of, bare=bare)
        for pattern in _extra_configs_missing(path, parser):
            # #542: no build environment, because what would hold it is not
            # there (a root platformio.ini alone): the bill is incomplete
            _not_understood(path, f"extra_configs {pattern}: no file found, not read; "
                                  f"no build environment")
        _bare_names(path.parent, out, seen, bare, None)      # #527 (c)
        for dep in seen.values():
            # #542: no [env:…], no build: everything declared is excluded
            # with #532's reason, never "a self-contained library"
            if dep.scope != "excluded":
                dep.scope, dep.scope_reason = "excluded", PIO_NO_BOARD_REASON
    logger.info("Found %d libraries in %s", len(out), path)
    return out


def read_library_json(path: Path) -> list[Dependency]:
    """``dependencies`` of a PlatformIO ``library.json``."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        _not_understood(path, exc)
        return []
    deps = data.get("dependencies") if isinstance(data, dict) else None
    entries: list[str] = []
    if isinstance(deps, dict):
        for name, spec in deps.items():
            spec = spec if isinstance(spec, str) else ""
            entries.append(f"{name}={spec}" if "://" in spec else f"{name} @ {spec}"
                           if spec else str(name))
    elif isinstance(deps, list):
        for item in deps:
            if not isinstance(item, dict) or not isinstance(item.get("name"), str):
                continue
            owner = item.get("owner") if isinstance(item.get("owner"), str) else ""
            spec = item.get("version") if isinstance(item.get("version"), str) else ""
            full = f"{owner}/{item['name']}" if owner else item["name"]
            entries.append(f"{item['name']}={spec}" if "://" in spec
                           else f"{full} @ {spec}" if spec else full)
    elif deps is not None:
        _not_understood(path, "dependencies is neither a mapping nor a list")
    out = [d for d in (_pio_entry(e) for e in entries) if d is not None]
    logger.info("Found %d libraries in %s", len(out), path)
    return out


_DEPENDS = re.compile(r"^\s*(?P<name>[^(]+?)\s*(?:\((?P<spec>[^)]*)\))?\s*$")


def read_library_properties(path: Path) -> list[Dependency]:
    """``depends=`` of an Arduino ``library.properties``."""
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        _not_understood(path, exc)
        return []
    value = next((line.split("=", 1)[1] for line in lines
                  if line.split("=", 1)[0].strip() == "depends" and "=" in line), "")
    out: list[Dependency] = []
    for item in value.split(","):
        match = _DEPENDS.match(item)
        if not match or not match.group("name").strip():
            continue
        name = match.group("name").strip()
        spec = (match.group("spec") or "").strip()
        version = spec[1:].strip() if spec.startswith("=") and not spec.startswith("==") \
            else _exact(spec) if spec.startswith("==") else ""
        out.append(Dependency(
            name=name, version=version, ecosystem="arduino",
            purl=_purl("", name, version),
            declared_range="" if version or not spec else spec,
            source_kind="manifest" if spec and not version else "",
        ))
    logger.info("Found %d libraries in %s", len(out), path)
    return out
