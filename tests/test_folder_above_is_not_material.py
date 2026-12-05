"""#430: a folder named "tests" ABOVE the scanned project is no test material.

Measured 04.12.2026 (#301): the same two dcm4che POMs gave 0 excluded
components in .../fx and 5 in .../tests/fx; the whole dcm4che tree under a
folder "tests" 102 excluded instead of 102 optional. The pipeline's
components were judged by the parts of their ABSOLUTE path; the lockfile
path always took the parts inside the scanned folder.
"""

from __future__ import annotations

import json
import shutil
from collections import Counter
from pathlib import Path

from click.testing import CliRunner

from jochwacht_sbom.cli import main

DCM4CHE = Path(__file__).resolve().parent / "fixtures" / "dcm4che_dd6f352"


def _scopes(root: Path) -> Counter[str]:
    out = root.parent / f"{root.name}.json"
    res = CliRunner().invoke(main, [str(root), "--sbom", str(out)])
    assert res.exit_code == 0, res.output
    comps = json.loads(out.read_text(encoding="utf-8"))["components"]
    return Counter(c.get("scope", "required") for c in comps)


def test_a_tests_folder_above_the_project_changes_nothing(tmp_path: Path) -> None:
    plain = tmp_path / "app"
    below = tmp_path / "tests" / "app"
    for where in (plain, below):
        shutil.copytree(DCM4CHE, where, ignore=shutil.ignore_patterns("SOURCE.md"))
    assert _scopes(plain) == _scopes(below)
    # nothing for the folder; the one excluded is dcm4che-test-data, an own
    # module at <scope>test</scope> (#505)
    comps = json.loads((below.parent / "app.json").read_text(encoding="utf-8"))["components"]
    excluded = [c for c in comps if c.get("scope") == "excluded"]
    assert [c["name"] for c in excluded] == ["org.dcm4che/dcm4che-test-data"]
    assert not [p for c in comps for p in c.get("properties", [])
                if p["name"] == "jochwacht:excluded-folder"]


def test_test_material_inside_the_project_stays_excluded(tmp_path: Path) -> None:
    root = tmp_path / "tests" / "app"
    shutil.copytree(DCM4CHE / "dcm4che-core", root / "dcm4che-core")
    shutil.copytree(DCM4CHE / "dcm4che-tool", root / "examples" / "dcm4che-tool")
    out = tmp_path / "b.json"
    assert CliRunner().invoke(main, [str(root), "--sbom", str(out)]).exit_code == 0
    comps = {c["name"]: c.get("scope", "required")
             for c in json.loads(out.read_text(encoding="utf-8"))["components"]}
    assert comps["commons-cli/commons-cli"] == "excluded"       # examples/…/pom.xml
    assert comps["org.dcm4che/dcm4che-dict"] == "optional"       # dcm4che-core/pom.xml
