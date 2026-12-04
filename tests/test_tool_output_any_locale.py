"""Output of go, pkg-config, conan & co. is read as UTF-8, whatever the locale.

CI on windows-latest (0.22.0, 2dc37cb): `go list` printed a UTF-8 byte that
cp1252 cannot decode; subprocess's reader thread died, stdout stayed None and
the go.mod reader failed with TypeError — the bill INCOMPLETE. Reproduced on
Linux under the C locale without UTF-8 mode (ASCII).
"""

from __future__ import annotations

import ast
import os
import subprocess
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"

CALLS = {
    "go": "from jochwacht_sbom.sbom.scanner import _run_go\n"
          "print(ascii(_run_go(['x'], Path('.'))))",
    "sysresolve": "from jochwacht_sbom.sbom.sysresolve import _run\n"
                  "print(ascii(_run(['go'])))",
    "tier1": "from jochwacht_sbom.analyzer.pipeline.tier1_cli import _run_cmd\n"
             "print(ascii(_run_cmd(['go']).stdout))",
}


@pytest.mark.skipif(sys.platform == "win32", reason="the C locale is POSIX")
@pytest.mark.parametrize("call", sorted(CALLS))
def test_a_non_ascii_byte_under_an_ascii_locale(tmp_path: Path, call: str) -> None:
    fake = tmp_path / "bin" / "go"
    fake.parent.mkdir()
    fake.write_text('#!/bin/sh\nprintf "a \\342\\200\\235 b\\n"\n', encoding="utf-8")
    fake.chmod(0o755)
    env = {**os.environ, "PATH": f"{fake.parent}{os.pathsep}{os.environ['PATH']}",
           "LC_ALL": "C", "PYTHONCOERCECLOCALE": "0", "PYTHONUTF8": "0",
           "PYTHONPATH": str(SRC)}
    code = "from pathlib import Path\n" + CALLS[call]
    res = subprocess.run([sys.executable, "-X", "utf8=0", "-c", code], cwd=tmp_path,
                         env=env, capture_output=True, text=True, encoding="utf-8",
                         check=False)
    assert res.returncode == 0, res.stderr[-600:]
    assert "a \\u201d b" in res.stdout


def test_every_text_subprocess_names_its_encoding() -> None:
    missing = []
    for path in SRC.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"run", "check_output", "Popen"}):
                continue
            kw = {k.arg: k.value for k in node.keywords}
            text = kw.get("text") or kw.get("universal_newlines")
            if isinstance(text, ast.Constant) and text.value and "encoding" not in kw:
                missing.append(f"{path.relative_to(SRC)}:{node.lineno}")
    assert missing == []
