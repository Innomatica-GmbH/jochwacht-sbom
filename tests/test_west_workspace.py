"""WestWorkspace (#961): the folders of a west workspace's projects."""

from __future__ import annotations

from pathlib import Path

from jochwacht_sbom.west_workspace import WestWorkspace


def _workspace(top: Path, config: str, manifest: str) -> WestWorkspace:
    (top / ".west").mkdir(parents=True)
    (top / ".west" / "config").write_text(config)
    (top / "app").mkdir()
    (top / "app" / "west.yml").write_text(manifest)
    found = WestWorkspace.around(top / "app")
    assert found is not None
    return found


def test_an_import_with_a_path_prefix_places_its_projects_below_it(tmp_path: Path) -> None:
    ws = _workspace(tmp_path, "[manifest]\npath = app\nfile = west.yml\n",
                    "manifest:\n  projects:\n"
                    "    - name: zephyr\n      import:\n        path-prefix: deps\n")
    (tmp_path / "zephyr").mkdir()
    (tmp_path / "zephyr" / "west.yml").write_text(
        "manifest:\n  projects:\n    - name: hal_nordic\n      path: modules/hal/nordic\n")
    assert ws.projects() == {"zephyr": "zephyr", "hal_nordic": "deps/modules/hal/nordic"}
    assert ws.repositories() == ["app", "zephyr", "deps/modules/hal/nordic"]


def test_zephyr_base_of_the_config_wins(tmp_path: Path) -> None:
    ws = _workspace(tmp_path, "[manifest]\npath = app\n[zephyr]\nbase = deps/zephyr\n",
                    "manifest:\n  projects: []\n")
    assert (ws.manifest_path, ws.manifest_file, ws.zephyr_base) == (
        "app", "west.yml", "deps/zephyr")


def test_a_module_states_cpe_and_purl(tmp_path: Path) -> None:
    ws = _workspace(tmp_path, "[manifest]\npath = app\n", "manifest:\n  projects: []\n")
    (tmp_path / "m" / "zephyr").mkdir(parents=True)
    (tmp_path / "m" / "zephyr" / "module.yml").write_text(
        "security:\n  external-references:\n"
        "    - cpe:2.3:a:trustedfirmware:tf-psa-crypto:1.1.1:*:*:*:*:*:*:*\n"
        "    - pkg:github/Mbed-TLS/TF-PSA-Crypto@v1.1.1\n")
    assert ws.references("m") == ("cpe:2.3:a:trustedfirmware:tf-psa-crypto:1.1.1:*:*:*:*:*:*:*",
                                  "pkg:github/Mbed-TLS/TF-PSA-Crypto@v1.1.1")
    assert ws.references("absent") == ("", "")
