"""How workspace.tar.xz was made (#961), from a real west workspace and build.

The workspace: ``west init -m https://github.com/zephyrproject-rtos/zephyr --mr
v4.5.0``, ``manifest.project-filter`` on cmsis, cmsis_6, hal_nordic, mcuboot,
mbedtls, tf-psa-crypto, tf-psa-crypto-drivers, zcbor, segger, picolibc and
littlefs, ``west update``, Zephyr SDK 1.0.1, then::

    west build -b nrf52840dk/nrf52840 -d build/smp_svr --sysbuild \\
        zephyr/samples/subsys/mgmt/mcumgr/smp_svr -- -DEXTRA_CONF_FILE=bt.conf

The archive keeps real files of it, unchanged but for the paths of the
machine: the build's own files (domains.yaml, the caches, build.ninja,
compile_commands.json, zephyr_modules.txt, version.h of both images), the
manifest, one real file of each fetched project (its zephyr/module.yml), the
header holding the mbedTLS version, the CMakeLists.txt of the sample, and the package
files of the tools that gave the noise (requirements of zephyr and mcuboot,
mcuboot's Cargo and go.mod, its .gitmodules with the submodules not fetched,
the npm files of zephyr's CI scripts). ``library/ssl_tls.c`` of mbedTLS
stands empty: its presence alone marks the folder as the known copied library
(sbom/copied.py), and the archive carries no third-party source.
Paths of the build machine become ``/work/…`` and ``/home/user``: the test
reads the build from another folder than the recorded one, as a CI does.

Usage: python make_fixture.py <workspace> <out.tar.xz>
"""

from __future__ import annotations

import io
import sys
import tarfile
from pathlib import Path

FILES = [
    ".west/config",
    "zephyr/west.yml",
    "zephyr/VERSION",
    "zephyr/samples/subsys/mgmt/mcumgr/smp_svr/CMakeLists.txt",
    "zephyr/scripts/requirements-base.txt",
    "zephyr/doc/requirements.txt",
    "modules/crypto/mbedtls/include/mbedtls/build_info.h",
    "bootloader/mcuboot/go.mod",
    "bootloader/mcuboot/Cargo.toml",
    "bootloader/mcuboot/Cargo.lock",
    "bootloader/mcuboot/.gitmodules",
    "bootloader/mcuboot/scripts/requirements.txt",
    "zephyr/scripts/ci/package.json",
    "zephyr/scripts/ci/package-lock.json",
    "build/smp_svr/CMakeCache.txt",
    "build/smp_svr/domains.yaml",
    "build/smp_svr/build.ninja",
] + [f"build/smp_svr/{image}/{name}" for image in ("smp_svr", "mcuboot") for name in (
    "CMakeCache.txt", "compile_commands.json", "zephyr_modules.txt",
    "zephyr/include/generated/zephyr/version.h")]
MODULES = ["modules/hal/cmsis", "modules/hal/cmsis_6", "modules/hal/nordic", "modules/fs/littlefs",
           "modules/crypto/mbedtls", "bootloader/mcuboot", "modules/lib/picolibc",
           "modules/debug/segger", "modules/crypto/tf-psa-crypto",
           "modules/crypto/tf-psa-crypto-drivers", "modules/lib/zcbor"]
#: submodules of mcuboot that are not fetched: git leaves the folder empty
EMPTY = ["bootloader/mcuboot/ext/mbedtls-3.6.0", "bootloader/mcuboot/ext/mbedtls-4.1.0",
         "bootloader/mcuboot/boot/cypress/libs/mtb-pdl-cat1"]


def main(workspace: Path, out: Path) -> None:
    ws = str(workspace.resolve())
    machine = [(ws, "/work/ws"), (str(workspace.resolve().parent), "/work"),
               (str(Path.home()), "/home/user")]
    with tarfile.open(out, "w:xz") as tar:
        for rel in FILES + [f"{m}/zephyr/module.yml" for m in MODULES]:
            data = (workspace / rel).read_bytes()
            if rel.startswith("build/"):
                text = data.decode("utf-8")
                for old, new in machine:
                    text = text.replace(old, new)
                data = text.encode("utf-8")
            info = tarfile.TarInfo(f"ws/{rel}")
            info.size, info.mode, info.mtime = len(data), 0o644, 0
            tar.addfile(info, io.BytesIO(data))
        info = tarfile.TarInfo("ws/modules/crypto/mbedtls/library/ssl_tls.c")
        info.size, info.mode, info.mtime = 0, 0o644, 0
        tar.addfile(info, io.BytesIO(b""))
        for rel in EMPTY:
            info = tarfile.TarInfo(f"ws/{rel}")
            info.type, info.mode, info.mtime = tarfile.DIRTYPE, 0o755, 0
            tar.addfile(info)


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
