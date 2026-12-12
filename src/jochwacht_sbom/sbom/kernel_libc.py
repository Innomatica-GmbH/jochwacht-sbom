"""Whether a build's package list holds the Linux kernel and the C library (F26).

Shared file: the open collector carries a generated copy (ci/sync-twin.py).
A Buildroot or Yocto list without them is incomplete (Befund 37 of #872: a
list without linux, busybox and glibc looked valid); suite and collector say
it with the same words. Standard library only.
"""

from __future__ import annotations

import re

#: The C libraries a build may carry, by package name: Buildroot's glibc,
#: musl, uclibc, Yocto's libc6 (glibc after the Debian renaming) or musl; an
#: external Buildroot toolchain brings its own (``toolchain-external-*``, it
#: installs the libc on the target).
_LIBC_NAMES = frozenset({"glibc", "libc6", "musl", "uclibc", "uclibc-ng", "newlib"})


def _is_kernel(name: str) -> bool:
    """Buildroot's kernel package ``linux`` or the kernel packages of a Yocto
    image (``kernel``, ``kernel-6.18.24-yocto-standard``, ``kernel-image-…``)
    or the recipe ``linux-yocto*``.
    ``linux-headers``, ``linux-firmware`` and the like are no kernel."""
    return (name in ("linux", "kernel") or name.startswith(("kernel-image", "linux-yocto"))
            or bool(re.match(r"kernel-\d", name)))


def missing_kernel_libc(names: list[str] | set[str]) -> list[str]:
    """Which of "kernel" and "libc" no delivered package name stands for.

    Kernel: see _is_kernel. libc: glibc/libc6, musl, uClibc(-ng), newlib or
    an external Buildroot toolchain. An empty list means both are there.
    """
    low = {n.lower() for n in names}
    missing: list[str] = []
    if not any(_is_kernel(n) for n in low):
        missing.append("kernel")
    if not (low & _LIBC_NAMES or any(n.startswith("toolchain-external") for n in low)):
        missing.append("libc")
    return missing


def kernel_libc_warning(where: str, missing: list[str]) -> str:
    """The warning for a build whose package list lacks the kernel or the libc."""
    what = " and ".join({"kernel": "the Linux kernel", "libc": "the C library"}[m]
                        for m in missing)
    return (f"{where}: {what} not found in the package list. The SBOM is incomplete: "
            "scan the build directory after the build (Buildroot: the folder with "
            ".config; Yocto: the build folder with tmp/deploy), or add the missing "
            "component by hand if your product takes it from elsewhere.")
