"""Assemble the F26 fixture from a real Buildroot 2026.02.3 tree and a real build.

In-tree layout (no absolute paths): <out>/buildroot/ is the Buildroot tree,
trimmed to the packages the configuration uses, with the build's .config at
its top and output/ holding real files of the build: packages-file-list.txt,
target/bin/busybox and the files of output/build named on the command line
(the counter-check that the unpacked sources are not read as projects).
Usage: make_fixture.py SRC BUILD OUT [output/build files ...]
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

src, build, out = (Path(a).resolve() for a in sys.argv[1:4])
tree = out / "buildroot"
if out.exists():
    shutil.rmtree(out)
info = json.loads(subprocess.run(["make", "-s", "-C", str(build), "show-info"],
                                 capture_output=True, check=True).stdout)
keep = set()
for entry in info.values():
    pdir = entry.get("package_dir") or ""
    parts = Path(pdir).parts
    if len(parts) >= 2 and parts[0] == "package":
        keep.add(parts[1])
    elif parts:
        keep.add(parts[0])


def ignore(dirpath: str, names: list[str]) -> set[str]:
    rel = Path(dirpath).relative_to(src)
    drop = {".git"}
    if rel == Path("."):
        drop |= {"dl", "output", ".config", ".config.old"}
    if rel == Path("package"):
        drop |= {n for n in names if (src / "package" / n).is_dir() and n not in keep
                 and not n.startswith("pkg-")}
    if rel == Path("board"):
        drop |= {n for n in names if n != "qemu"}
    if rel == Path("board/qemu"):
        drop |= {n for n in names if n not in ("aarch64-virt", "patches", "post-image.sh")}
    if rel == Path("configs"):
        drop |= {n for n in names if n != "qemu_aarch64_virt_defconfig"}
    if rel == Path("support"):
        drop |= {"testing"}
    if rel == Path("docs"):
        drop |= {n for n in names if n != "manual"}
    if rel == Path("docs/manual"):
        drop |= {n for n in names if n != "manual.mk"}
    return drop & set(names)


shutil.copytree(src, tree, ignore=ignore, symlinks=True)
shutil.copy2(build / ".config", tree / ".config")
# the defconfig path of the machine it was built on is no part of the build
config = tree / ".config"
stamp = config.stat()
text = config.read_text(encoding="utf-8")
text = re.sub(r'^BR2_DEFCONFIG=".*"$', 'BR2_DEFCONFIG="$(TOPDIR)/configs/'
              'qemu_aarch64_virt_defconfig"', text, flags=re.M)
config.write_text(text, encoding="utf-8")
os.utime(config, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))   # older than the build
# what Buildroot's utils/generate-cyclonedx downloads on its first run and
# keeps in dl/ (the parity test runs it without a network)
schema = src / "dl" / "cyclonedx" / "spdx-1.6.schema.json"
(tree / "dl" / "cyclonedx").mkdir(parents=True)
shutil.copy2(schema, tree / "dl" / "cyclonedx" / schema.name)
o = tree / "output"
# what the build lists per package and the delivered file of busybox
(o / "build").mkdir(parents=True)
shutil.copy2(build / "build" / "packages-file-list.txt", o / "build" / "packages-file-list.txt")
(o / "target" / "bin").mkdir(parents=True)
shutil.copy2(build / "target" / "bin" / "busybox", o / "target" / "bin" / "busybox")
# real files of output/build (the unpacked package sources after `make`), for
# the counter-check: the generic scanners must not read them as the product
for rel in sys.argv[4:]:
    f = build / "build" / rel
    dst = o / "build" / rel
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(f, dst)
print(len(keep), "package folders kept")
