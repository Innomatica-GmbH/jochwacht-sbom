"""The standalone binary writes the same bill as the installed wheel (#320).

Run in the binary job of publish.yml, on the architecture the binary is
built for: both tools scan a small Node and a small Python project; the two
bills must be equal apart from serialNumber and timestamp, which are new on
every run. Exit 1 with the first difference otherwise.

    python ci/release/same_bill.py dist/jochwacht-sbom-<v>-linux-<arch> jochwacht-sbom
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

PROJECTS: dict[str, dict[str, str]] = {
    "node": {
        "package.json": json.dumps({"name": "app", "version": "1.0.0", "license": "MIT"}),
        "package-lock.json": json.dumps({"name": "app", "lockfileVersion": 3, "packages": {
            "": {"name": "app", "version": "1.0.0"},
            "node_modules/express": {"version": "4.22.3", "license": "MIT"},
            "node_modules/left-pad": {"version": "1.3.0", "dev": True}}}),
    },
    "python": {
        "requirements.txt": "requests==2.32.3\nurllib3==2.2.2\n",
        "pyproject.toml": '[project]\nname = "svc"\nversion = "0.1.0"\n'
                          'dependencies = ["requests>=2.31"]\n',
    },
}


def _bill(tool: str, project: Path, out: Path) -> dict[str, Any]:
    subprocess.run([tool, str(project), "--sbom", str(out)], check=True,  # noqa: S603
                   stdin=subprocess.DEVNULL)
    doc: dict[str, Any] = json.loads(out.read_text(encoding="utf-8"))
    doc.pop("serialNumber", None)
    doc["metadata"].pop("timestamp", None)
    return doc


def main(binary: str, wheel: str) -> int:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name, files in PROJECTS.items():
            project = root / name
            project.mkdir()
            for file, text in files.items():
                (project / file).write_text(text, encoding="utf-8")
            a = _bill(binary, project, root / f"{name}-binary.json")
            b = _bill(wheel, project, root / f"{name}-wheel.json")
            if a != b:
                print(f"{name}: the binary's bill differs from the wheel's", file=sys.stderr)
                print(json.dumps(a, indent=1)[:2000], json.dumps(b, indent=1)[:2000],
                      sep="\n---\n", file=sys.stderr)
                return 1
            print(f"{name}: same bill ({len(a['components'])} components)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
