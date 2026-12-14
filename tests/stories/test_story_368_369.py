"""story(368) and story(369): a Go bill holds the built modules and the
standard library with its version.

The real case: coredns v1.11.3 (kunde4, 03.12.2026, 0.21.1: every go.sum
line a component, /go.mod lines included, golang.org/x/net in 11 versions,
``%2F`` in the purl, no standard library). The story workflow checks it out
and fills the Go module cache (``go mod download``); JW_STORY_COREDNS names
the checkout. The collector itself never lets go download anything.
"""

from __future__ import annotations

import collections
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from storykit import props, valid_cyclonedx

pytestmark = [pytest.mark.story(368), pytest.mark.story(369)]

GO_MISSING = ("Go: Go toolchain missing: the Go part of the bill is imprecise (go.mod "
              "requirements, not the built modules). Create the bill with Go installed.")


@pytest.fixture
def coredns(tmp_path: Path) -> Path:
    where = os.environ.get("JW_STORY_COREDNS", "")
    if not where or not (Path(where) / "go.mod").is_file():
        pytest.fail("JW_STORY_COREDNS must name a coredns v1.11.3 checkout with its modules "
                    "in the Go module cache (.github/workflows/story.yml prepares it)")
    proj = tmp_path / "coredns"
    shutil.copytree(where, proj, ignore=shutil.ignore_patterns(".git"))
    return proj


def _go(*args: str, cwd: Path) -> str:
    env = {**os.environ, "GOFLAGS": "-mod=mod", "GOPROXY": "off"}
    return subprocess.run(["go", *args], cwd=cwd, env=env, capture_output=True, text=True,
                          check=True).stdout


def _requires(go_mod: Path) -> dict[str, str]:
    """go.mod's require lines, path -> version without v."""
    out: dict[str, str] = {}
    block = False
    for raw in go_mod.read_text(encoding="utf-8").splitlines():
        line = raw.split("//", 1)[0].strip()
        if line.startswith("require ("):
            block = True
        elif block and line == ")":
            block = False
        elif block and line or line.startswith("require "):
            parts = line.removeprefix("require ").split()
            if len(parts) == 2:
                out[parts[0]] = parts[1].removeprefix("v")
    return out


def _golang(b: Any) -> list[dict[str, Any]]:
    return b.of("pkg:golang/")


def _without_go(tmp_path: Path) -> dict[str, str]:
    empty = tmp_path / "no-go-here"
    empty.mkdir(exist_ok=True)
    return {"PATH": str(empty)}


@pytest.mark.skipif(shutil.which("go") is None, reason="needs the Go toolchain")
def test_with_go_the_bill_is_the_built_set(
        coredns: Path, bill: Any) -> None:
    built = {ln.split()[0]: ln.split()[1].removeprefix("v") for ln in _go(
        "list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}"
        "{{end}}{{end}}", "./...", cwd=coredns).splitlines() if ln.strip()}
    b = bill(coredns)
    assert b.exit_code == 0, b.output
    mods = {c["name"]: c.get("version") for c in _golang(b) if c["name"] != "stdlib"}
    assert mods == built                              # 120 with go 1.22.2, measured
    assert max(collections.Counter(c["name"] for c in _golang(b)).values()) == 1
    assert not any("%2F" in c["purl"] for c in _golang(b))
    assert "pkg:golang/github.com/miekg/dns@" + built["github.com/miekg/dns"] in {
        c["purl"] for c in _golang(b)}
    # the modules built; the standard library has its own rule below
    assert not any("jochwacht:version-unresolved" in props(c) for c in _golang(b)
                   if c["name"] != "stdlib")
    # 369, #961: the standard library at the version go.mod fixes, never the
    # Go of the machine running the scan; coredns v1.11.3 says "go 1.21",
    # which fixes none
    stdlib = next(c for c in _golang(b) if c["name"] == "stdlib")
    assert "version" not in stdlib and stdlib["purl"] == "pkg:golang/stdlib"
    assert "jochwacht:go-version-source" not in props(stdlib)
    assert props(stdlib)["jochwacht:declared-range"] == ">=1.21"
    assert "Go toolchain missing" not in b.output
    valid_cyclonedx(b.doc)


def test_without_go_and_vendor_only_the_go_mod_requirements_unresolved(
        coredns: Path, tmp_path: Path, bill: Any) -> None:
    required = _requires(coredns / "go.mod")
    b = bill(coredns, env=_without_go(tmp_path))
    assert b.exit_code == 0, b.output
    mods = {c["name"]: c.get("version") for c in _golang(b) if c["name"] != "stdlib"}
    assert mods == required                            # nothing from go.sum alone
    assert all(props(c)["jochwacht:version-unresolved"] for c in _golang(b))
    assert collections.Counter(c["name"] for c in _golang(b))["golang.org/x/net"] == 1
    assert b.last_line == GO_MISSING
    # 369: the version is not certain from "go 1.21": said, not left out
    stdlib = next(c for c in _golang(b) if c["name"] == "stdlib")
    assert "version" not in stdlib
    assert props(stdlib)["jochwacht:version-unresolved"] == "go.mod names only go 1.21"


@pytest.mark.skipif(shutil.which("go") is None, reason="needs the Go toolchain")
def test_vendor_modules_txt_is_the_list_without_go(coredns: Path, tmp_path: Path,
                                                   bill: Any) -> None:
    _go("mod", "vendor", cwd=coredns)
    listed = {}
    for line in (coredns / "vendor" / "modules.txt").read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if line.startswith("# ") and len(parts) >= 3 and parts[2] != "=>":
            listed[parts[1]] = parts[2].removeprefix("v")
    b = bill(coredns, env=_without_go(tmp_path))
    mods = {c["name"]: c.get("version") for c in _golang(b) if c["name"] != "stdlib"}
    assert mods == listed and len(listed) == 131
    assert not any("jochwacht:version-unresolved" in props(c)
                   for c in _golang(b) if c["name"] != "stdlib")
