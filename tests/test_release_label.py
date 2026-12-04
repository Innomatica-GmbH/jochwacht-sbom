"""--release and X-Version (REST contract v1, paths/ci.yaml uploadSbom).

The customer names the release of the product version they send. The label
travels as UTF-8 in X-Version, cleaned like X-Product; more than 100
characters is refused, never shortened. Without X-Version the service reads
metadata.component.version, and "unspecified" counts as no version (422
version_label_missing). The collector therefore never writes "unspecified"
and refuses --send without a label before anything leaves the house.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner
from test_send_status import BASE, KEY, FakeOpener, problem, result

from jochwacht_sbom import api
from jochwacht_sbom.api import ApiError, Client, UploadVersion
from jochwacht_sbom.cli import main
from jochwacht_sbom.collector import collect_components
from jochwacht_sbom.sbom_out import build_cyclonedx, upload_bytes


def _project(tmp_path: Path) -> Path:
    proj = tmp_path / "repo"
    proj.mkdir()
    (proj / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    return proj


def _send(label: str, opener: FakeOpener) -> None:
    Client(BASE, KEY, opener=opener).upload(b"{}", product="fw",
                                            version=UploadVersion(label=label, kind="tag"))


# --- the header ---------------------------------------------------------------------

def test_the_label_travels_as_utf8_in_x_version() -> None:
    opener = FakeOpener([(201, result(), {})])
    _send("  2026.11 Süd  ", opener)
    assert opener.requests[0].get_header("X-version") == "2026.11 Süd".encode()


def test_without_a_label_no_header_is_sent() -> None:
    """The service then takes the SBOM's own version (X-Version is optional)."""
    opener = FakeOpener([(201, result(), {})])
    _send("", opener)
    assert opener.requests[0].get_header("X-version") is None


@pytest.mark.parametrize("bad", [
    "1.0\nX-Api-Key: x", "1.0\r", "1.0" + chr(0), "1.0" + chr(0x202E), "1.0" + chr(0x2028),
    "1.0" + chr(0x200B), "1.0" + chr(0x1B) + "[31m",
])
def test_a_label_with_a_control_or_invisible_character_is_refused(bad: str) -> None:
    opener = FakeOpener([])
    with pytest.raises(ApiError) as caught:
        _send(bad, opener)
    assert "release" in str(caught.value) and not opener.requests


def test_more_than_100_characters_is_refused_never_shortened() -> None:
    opener = FakeOpener([(201, result(), {})])
    _send("r" * 100, opener)
    assert opener.requests[0].get_header("X-version") == b"r" * 100
    with pytest.raises(ApiError) as caught:
        _send("r" * 101, FakeOpener([]))
    assert "100" in str(caught.value)


@pytest.mark.parametrize(("code", "words"), [
    ("version_label_missing", "--release"),
    ("version_label_invalid", "100"),
])
def test_the_two_refusals_have_our_own_sentence(code: str, words: str) -> None:
    opener = FakeOpener([(422, problem(422, code), {})])
    with pytest.raises(ApiError) as caught:
        _send("1.0", opener)
    assert words in str(caught.value) and code in str(caught.value)


# --- the bills ----------------------------------------------------------------------

def test_no_bill_says_unspecified(tmp_path: Path) -> None:
    components, stats = collect_components(_project(tmp_path))
    for doc, name in ((build_cyclonedx(components, stats, project_name="fw"), "fw"),
                      (json.loads(upload_bytes(components, stats)), "product")):
        meta = doc["metadata"]["component"]
        assert meta["name"] == name          # the upload never names the folder
        assert "version" not in meta, meta


def test_the_label_is_the_version_in_both_bills(tmp_path: Path) -> None:
    components, stats = collect_components(_project(tmp_path))
    full = build_cyclonedx(components, stats, project_name="fw", release="1.4.2")
    sent = json.loads(upload_bytes(components, stats, release="1.4.2"))
    assert full["metadata"]["component"]["version"] == "1.4.2"
    assert sent["metadata"]["component"]["version"] == "1.4.2"


# --- the CLI ------------------------------------------------------------------------

def _fake_upload(monkeypatch: Any, calls: list[dict[str, Any]],
                 answer: dict[str, Any] | None = None) -> None:
    def upload(self: Any, sbom: bytes, *, product: str,
               version: UploadVersion) -> dict[str, Any]:
        calls.append({"sbom": sbom, "product": product, "release": version.label,
                      "kind": version.kind})
        return answer or result()

    monkeypatch.setattr(api.Client, "upload", upload)
    monkeypatch.setenv("JOCHWACHT_API_KEY", KEY)


def test_send_without_a_label_is_refused_before_anything_leaves(
    tmp_path: Path, monkeypatch: Any,
) -> None:
    calls: list[dict[str, Any]] = []
    _fake_upload(monkeypatch, calls)
    monkeypatch.delenv(api.RELEASE_ENV, raising=False)
    proj = _project(tmp_path)
    res = CliRunner().invoke(main, [str(proj), "--send", "--yes"])
    assert res.exit_code != 0
    assert calls == []
    assert not (proj / ".jochwacht" / "sent.cdx.json").exists()
    out = " ".join(res.output.split())
    assert "--release" in out and api.RELEASE_ENV in out


def test_send_with_a_label_names_it_everywhere(tmp_path: Path, monkeypatch: Any) -> None:
    calls: list[dict[str, Any]] = []
    _fake_upload(monkeypatch, calls, result(label="1.4.2"))
    monkeypatch.delenv(api.RELEASE_ENV, raising=False)
    proj = _project(tmp_path)
    res = CliRunner().invoke(main, [str(proj), "--send", "--yes", "--release", "1.4.2"])
    assert res.exit_code == 0, res.output
    assert [c["release"] for c in calls] == ["1.4.2"]
    sent = json.loads(calls[0]["sbom"])
    assert sent["metadata"]["component"]["version"] == "1.4.2"
    local = json.loads((proj / "sbom.cdx.json").read_text(encoding="utf-8"))
    assert local["metadata"]["component"]["version"] == "1.4.2"
    out = " ".join(res.output.split())
    assert "version 1.4.2 (tag)" in out


def test_the_label_comes_from_the_environment_too(tmp_path: Path, monkeypatch: Any) -> None:
    calls: list[dict[str, Any]] = []
    _fake_upload(monkeypatch, calls)
    monkeypatch.setenv(api.RELEASE_ENV, "2026.11")
    res = CliRunner().invoke(main, [str(_project(tmp_path)), "--send", "--yes"])
    assert res.exit_code == 0, res.output
    assert [c["release"] for c in calls] == ["2026.11"]


def test_a_bad_label_is_refused_before_the_copy_is_written(
    tmp_path: Path, monkeypatch: Any,
) -> None:
    calls: list[dict[str, Any]] = []
    _fake_upload(monkeypatch, calls)
    proj = _project(tmp_path)
    res = CliRunner().invoke(main, [str(proj), "--send", "--yes", "--release", "r" * 101])
    assert res.exit_code != 0 and calls == []
    assert not (proj / ".jochwacht" / "sent.cdx.json").exists()
