"""#407: the upload contract "accepted upl_… → state → result from the status".

Against the contract of Backend (~/uebergaben/backend-an-jochwacht-sbom-
upload-vertrag-407-2026-12-04.md, its three settings confirmed by the
coordination on 04.12.2026): POST /v1/sbom-uploads answers 201 with upl_…,
state (ingesting|ingested|ingest_failed), status_href and light_href, never
with the result; GET status_href is 200 with the state, the result fields once
ingested (null before), failure_reason (a code of the service's list) and
detail when ingest_failed. The light answers 503 upload_ingesting while the
upload is read in and 409 ingest_failed after a failure. An answer without
state is the contract before #407.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner
from doctexts import every_text
from test_send_status import (
    BASE,
    ENV,
    HREF,
    KEY,
    PRD,
    UPL,
    FakeOpener,
    _project,
    _wait,
    problem,
)

from jochwacht_sbom import api, cli
from jochwacht_sbom.api import ApiError, Client

GREEN = "Jochwacht: No open findings in this version. https://portal.example.test/x\n"
STATUS = f"/v1/sbom-uploads/{UPL}"
PORTAL = f"https://portal.example.test/portal/products/{PRD}/versions/1.4.2"
_RESULT = ("unchanged", "replaced", "added", "removed", "confirmation_pending",
           "check_deferred")


def accepted(state: str, **over: Any) -> dict[str, Any]:
    """The 201 of the contract, section 1: id, state and both addresses."""
    body: dict[str, Any] = {"sbom_upload_public_id": UPL, "product_public_id": PRD,
                            "label": "1.4.2", "kind": "tag", "state": state,
                            "status_href": f"{BASE}{STATUS}", "light_href": f"{BASE}{HREF}"}
    body.update(over)
    return body


def status_body(state: str, **over: Any) -> dict[str, Any]:
    """The 200 of GET status_href, section 2: the result fields null unless
    ingested, failure_reason null unless ingest_failed."""
    body: dict[str, Any] = {"sbom_upload_public_id": UPL, "product_public_id": PRD,
                            "label": "1.4.2", "kind": "tag", "state": state,
                            "failure_reason": None, "portal_url": PORTAL,
                            "light_href": f"{BASE}{HREF}", **dict.fromkeys(_RESULT)}
    if state == api.INGESTED:
        body |= {"unchanged": False, "replaced": False, "added": 7, "removed": 2,
                 "confirmation_pending": False, "check_deferred": False}
    body.update(over)
    return body


def _send(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, first: dict[str, Any],
          states: list[tuple[int, dict[str, Any]]], *args: str) -> tuple[Any, list[str], Path]:
    asked: list[str] = []

    def upload_state(self: Client, path: str) -> tuple[int, dict[str, Any], float | None]:
        asked.append(path)
        status, body = states.pop(0)
        return status, body, None

    monkeypatch.setattr(Client, "upload", lambda self, sbom, **_: dict(first))
    monkeypatch.setattr(Client, "upload_state", upload_state)
    monkeypatch.setattr(time, "sleep", lambda s: None)
    proj = _project(tmp_path)
    res = CliRunner().invoke(cli.main, [str(proj), "--send", "--yes", *args], env=ENV)
    return res, asked, proj


# --- --send ---------------------------------------------------------------------------

def test_send_waits_until_ingested_and_shows_the_result_of_the_status(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    res, asked, proj = _send(tmp_path, monkeypatch, accepted(api.INGESTING),
                             [(200, status_body(api.INGESTING)),
                              (200, status_body(api.INGESTED))])
    assert res.exit_code == 0, res.output
    assert asked == [STATUS] * 2
    out = " ".join(res.output.split())
    assert "7 added, 2 removed" in out and "waiting: ingesting" in out
    saved = json.loads((proj / ".jochwacht" / "last-upload.json").read_text(encoding="utf-8"))
    assert saved["answer"]["state"] == api.INGESTED
    assert saved["answer"]["light_href"] == f"{BASE}{HREF}"


def test_an_answer_saying_ingested_still_reads_the_result_from_the_status(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Contract section 1: the 201 never holds added/removed, even when the
    service read the SBOM in within the request ("never rely on it")."""
    res, asked, _ = _send(tmp_path, monkeypatch, accepted(api.INGESTED),
                          [(200, status_body(api.INGESTED, added=3, removed=0))])
    assert res.exit_code == 0 and asked == [STATUS]
    assert "3 added, 0 removed" in " ".join(res.output.split())


def test_unchanged_comes_from_the_status(tmp_path: Path,
                                         monkeypatch: pytest.MonkeyPatch) -> None:
    """Setting 1: no 200 unchanged at the send any more."""
    res, _, _ = _send(tmp_path, monkeypatch, accepted(api.INGESTED),
                      [(200, status_body(api.INGESTED, unchanged=True, added=0,
                                         removed=0))])
    out = " ".join(res.output.split())
    assert res.exit_code == 0 and "the same content as the SBOM in force" in out


def test_a_replaced_bill_is_said_in_its_own_line(tmp_path: Path,
                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    """#394 (neukunde R13): the tag 3.0.0-beta.4 in development, 1187
    components, was replaced by another SBOM; the output said only "98 added,
    1187 removed". The field replaced comes with the counts of the status."""
    res, _, _ = _send(tmp_path, monkeypatch, accepted(api.INGESTING, label="3.0.0-beta.4"),
                      [(200, status_body(api.INGESTED, label="3.0.0-beta.4", added=98,
                                         removed=1187, replaced=True))])
    out = " ".join(res.output.split())
    assert res.exit_code == 0
    assert ("Replaced: the SBOM in force of version 3.0.0-beta.4 (1187 removed, 98 added)."
            in out)


@pytest.mark.parametrize("over", [{"replaced": False}, {"replaced": True, "unchanged": True}])
def test_a_new_version_or_unchanged_content_is_no_replacement(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, over: dict[str, Any]) -> None:
    res, _, _ = _send(tmp_path, monkeypatch, accepted(api.INGESTING),
                      [(200, status_body(api.INGESTED, **over))])
    assert res.exit_code == 0 and "Replaced" not in res.output


def test_confirmation_pending_keeps_the_exit_code_of_the_old_409(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Setting 1: no 409 sbom_correction_pending at the send; the status says
    confirmation_pending. The exit code stays 1, as for the 409 up to 0.22."""
    res, _, _ = _send(tmp_path, monkeypatch, accepted(api.INGESTED),
                      [(200, status_body(api.INGESTED, confirmation_pending=True,
                                         added=4, removed=1))])
    out = " ".join(res.output.split())
    assert res.exit_code == 1
    assert "waits for a person to confirm it in the portal" in out and PORTAL in out
    assert "Replaced" not in out and "4 added" not in out


def test_the_same_content_as_the_waiting_correction_still_waits_for_the_portal(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Addendum of 04.12.2026 (1): a send equal to the waiting correction gets
    its own upl_…; the status says unchanged and confirmation_pending. The
    waiting confirmation decides: exit 1 with the portal, not "nothing new"."""
    res, _, _ = _send(tmp_path, monkeypatch, accepted(api.INGESTING),
                      [(200, status_body(api.INGESTED, unchanged=True,
                                         confirmation_pending=True, added=0, removed=0))])
    out = " ".join(res.output.split())
    assert res.exit_code == 1
    assert "waits for a person to confirm it in the portal" in out and PORTAL in out
    assert "the same content as the SBOM in force" not in out


@pytest.mark.parametrize("reason", ["product_archived", "version_withdrawn",
                                    "version_kind_conflict", "monitoring_ended",
                                    "interrupted", "internal_error"])
def test_every_failure_reason_of_the_list_is_exit_3_with_its_code(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reason: str) -> None:
    """Addendum of 04.12.2026 (2, 3): the closed list of failure_reason, among
    them ``interrupted`` (10 min ingesting); the tool names the code and the
    service's detail and branches on none."""
    res, _, _ = _send(tmp_path, monkeypatch, accepted(api.INGESTING),
                      [(200, status_body(api.INGESTING)),
                       (200, status_body(api.INGEST_FAILED, failure_reason=reason))])
    out = " ".join(res.output.split())
    assert res.exit_code == 3
    assert f"Ingest failed ({reason}): Jochwacht accepted the SBOM" in out
    assert "None" not in out


def test_an_interrupted_ingest_found_by_status_is_exit_3(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The send gave up waiting; ``status`` later finds the upload interrupted."""
    res, _ = _status(tmp_path, monkeypatch, accepted(api.INGESTING),
                     [(200, status_body(api.INGEST_FAILED, failure_reason="interrupted",
                                        detail="Send the SBOM again."), {})])
    assert res.exit_code == 3
    assert res.stdout.startswith("Ingest failed (interrupted)")
    assert "Send the SBOM again." in res.stdout


def test_ingest_failed_is_exit_3_with_the_code_and_the_detail(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    res, _, _ = _send(tmp_path, monkeypatch, accepted(api.INGESTING),
                      [(200, status_body(api.INGEST_FAILED,
                                         failure_reason="sbom_components_invalid",
                                         detail="3 components without a name."))])
    out = " ".join(res.output.split())
    assert res.exit_code == api.EXIT_INGEST_FAILED == 3
    assert "Ingest failed (sbom_components_invalid)" in out
    assert "3 components without a name." in out and "stays monitored" in out
    assert "added" not in out


def test_ingest_failed_in_the_first_answer_reads_the_reason_from_the_status(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    res, asked, _ = _send(tmp_path, monkeypatch, accepted(api.INGEST_FAILED),
                          [(200, status_body(api.INGEST_FAILED,
                                             failure_reason="sbom_parse_error"))])
    assert res.exit_code == 3 and asked == [STATUS]
    assert "Ingest failed (sbom_parse_error)" in " ".join(res.output.split())


def test_not_yet_ingested_when_the_wait_is_over_names_the_status_command(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    res, asked, _ = _send(tmp_path, monkeypatch, accepted(api.INGESTING),
                          [(200, status_body(api.INGESTING))], "--ingest-wait", "0")
    out = " ".join(res.output.split())
    assert res.exit_code == 0 and asked == [STATUS]
    assert f"Upload {UPL} accepted, not yet read in after 0 s" in out
    assert "jochwacht-sbom status --wait 600" in out
    assert "None" not in out and "0 added" not in out   # the null fields are never shown


def test_the_upload_status_is_asked_as_json_at_status_href() -> None:
    opener = FakeOpener([(200, status_body(api.INGESTED), {})])
    out = api.wait_for_ingest(Client(BASE, KEY, opener=opener), accepted(api.INGESTED),
                              wait=60, sleep=lambda s: None, clock=lambda: 0.0)
    [req] = opener.requests
    assert req.full_url == f"{BASE}{STATUS}" and req.get_method() == "GET"
    assert req.get_header("Accept") == "application/json"
    assert out["added"] == 7


def test_a_status_without_a_state_is_no_status() -> None:
    opener = FakeOpener([(200, {"added": 3}, {})])
    with pytest.raises(ApiError, match="no upload status"):
        api.wait_for_ingest(Client(BASE, KEY, opener=opener), accepted(api.INGESTED),
                            wait=60, sleep=lambda s: None, clock=lambda: 0.0)


def test_a_refusal_of_the_upload_status_is_an_error_without_the_key() -> None:
    opener = FakeOpener([(404, problem(404, "not_found"), {})])
    with pytest.raises(ApiError) as err:
        api.wait_for_ingest(Client(BASE, KEY, opener=opener), accepted(api.INGESTING),
                            wait=60, sleep=lambda s: None, clock=lambda: 0.0)
    assert "404 not_found" in str(err.value) and KEY not in str(err.value)


@pytest.mark.parametrize("href", [f"https://evil.example{STATUS}", f"http://api.jochwacht.dev{STATUS}",
                                  f"//evil.example{STATUS}", f"{STATUS}/../../portal",
                                  f"{STATUS}?x=1", f"https://u:p@api.jochwacht.dev{STATUS}"])
def test_a_foreign_status_href_is_refused(href: str) -> None:
    with pytest.raises(ApiError, match="no status of a Jochwacht upload"):
        api.upload_status_path(UPL, href=href, base=BASE)


def test_status_href_and_light_href_on_the_own_host_or_as_a_path() -> None:
    assert api.upload_status_path(UPL, href=f"{BASE}{STATUS}", base=BASE) == STATUS
    assert api.upload_status_path(UPL, href=STATUS, base=BASE) == STATUS
    assert api.status_path(f"{BASE}{HREF}", base=BASE) == HREF + "?purpose=build"
    with pytest.raises(ApiError):
        api.status_path(f"https://evil.example{HREF}", base=BASE)


@pytest.mark.parametrize("bad", ["upl_x", "../../v1/products", "upl_0123456789abcdef/../x", ""])
def test_a_foreign_upload_id_is_refused(bad: str) -> None:
    with pytest.raises(ApiError):
        api.upload_status_path(bad)


def test_an_answer_without_state_is_the_old_contract_and_final() -> None:
    old = {"sbom_upload_public_id": UPL, "added": 3, "light_href": HREF}
    assert api.wait_for_ingest(Client(BASE, KEY, opener=FakeOpener([])), old, wait=60) is old


# --- the light: 503 upload_ingesting, 409 ingest_failed --------------------------------

def test_the_light_waits_over_upload_ingesting_and_light_pending() -> None:
    opener = FakeOpener([(503, problem(503, "upload_ingesting"), {"Retry-After": "5"}),
                         (503, problem(503, "light_pending"), {"Retry-After": "30"}),
                         (200, GREEN, {})])
    res, slept = _wait(opener)
    assert (res.exit_code, res.line) == (0, GREEN.strip()) and slept == [5.0, 30.0]


def test_the_light_still_ingesting_when_wait_is_over_is_exit_2_with_its_own_line() -> None:
    opener = FakeOpener([(503, problem(503, "upload_ingesting"), {"Retry-After": "30"})] * 5)
    res, _ = _wait(opener, wait=70)
    assert res.exit_code == 2
    assert res.line.startswith("Not yet ingested: Jochwacht accepted the SBOM")


def test_the_light_of_a_failed_ingest_is_exit_3_with_the_reason() -> None:
    failed = problem(409, "ingest_failed", failure_reason="sbom_components_invalid")
    res, _ = _wait(FakeOpener([(409, failed, {})]))
    assert res.exit_code == 3
    assert res.line.startswith("Ingest failed (sbom_components_invalid)")
    assert KEY not in res.line


# --- status: the state first, then the light (contract section 4) --------------------

def _status(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, saved: dict[str, Any],
            answers: list[Any], *args: str) -> tuple[Any, FakeOpener]:
    api.save_last_upload(tmp_path, BASE, saved, components=12)
    opener = FakeOpener(answers)
    monkeypatch.setattr(api, "build_opener", lambda: opener)
    monkeypatch.setattr(time, "sleep", lambda s: None)
    res = CliRunner().invoke(cli.status_command, ["--project-dir", str(tmp_path), *args],
                             env={**ENV, "JOCHWACHT_PURPOSE": "build"})
    return res, opener


def test_status_reads_the_state_then_the_light(tmp_path: Path,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    res, opener = _status(tmp_path, monkeypatch, accepted(api.INGESTING),
                          [(200, status_body(api.INGESTING), {"Retry-After": "5"}),
                           (200, status_body(api.INGESTED, replaced=True, added=98,
                                             removed=1187), {}),
                           (200, GREEN, {})])
    assert res.exit_code == 0, res.output
    assert [r.full_url for r in opener.requests] == [f"{BASE}{STATUS}"] * 2 + [
        f"{BASE}{HREF}?purpose=build"]
    err = " ".join(res.stderr.split())
    assert "Ingested. Upload" in err and "Replaced: the SBOM in force" in err
    assert res.stdout.startswith("Jochwacht: No open findings")


def test_status_of_a_failed_ingest_is_exit_3(tmp_path: Path,
                                             monkeypatch: pytest.MonkeyPatch) -> None:
    res, opener = _status(tmp_path, monkeypatch, accepted(api.INGESTING),
                          [(200, status_body(api.INGEST_FAILED, failure_reason="sbom_x",
                                             detail="Nothing to read."), {})])
    assert res.exit_code == 3 and len(opener.requests) == 1
    assert res.stdout.startswith("Ingest failed (sbom_x)") and "Nothing to read." in res.stdout


def test_status_still_ingesting_after_wait_is_exit_2(tmp_path: Path,
                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    res, opener = _status(tmp_path, monkeypatch, accepted(api.INGESTING),
                          [(200, status_body(api.INGESTING), {})], "--wait", "0")
    assert res.exit_code == 2 and len(opener.requests) == 1
    assert res.stdout.startswith("Not yet ingested: Jochwacht accepted the SBOM")


def test_status_of_a_confirmation_pending_names_the_portal_then_the_light(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    res, _ = _status(tmp_path, monkeypatch, accepted(api.INGESTED),
                     [(200, status_body(api.INGESTED, confirmation_pending=True), {}),
                      (409, problem(409, "sbom_correction_pending"), {})])
    assert res.exit_code == 2                 # the light's 409, as up to 0.22
    assert PORTAL in " ".join(res.stderr.split())


def test_status_of_an_upload_before_407_asks_only_the_light(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    old = {"sbom_upload_public_id": UPL, "product_public_id": PRD, "label": "1.4.2",
           "kind": "tag", "added": 3, "removed": 0, "light_href": HREF}
    res, opener = _status(tmp_path, monkeypatch, old, [(200, GREEN, {})])
    assert res.exit_code == 0 and [r.full_url for r in opener.requests] == [
        f"{BASE}{HREF}?purpose=build"]


def test_the_readme_and_the_help_say_it() -> None:
    readme = " ".join((Path(__file__).resolve().parents[1] / "docs" / "sending.md")
                      .read_text(encoding="utf-8").split())
    assert "Accepted is not yet read in." in readme
    assert "never from the first answer" in readme
    codes = " ".join((Path(__file__).resolve().parents[1] / "docs" / "exit-codes.md")
                     .read_text(encoding="utf-8").split())
    assert ("| 3 | with `--send`: accepted, but Jochwacht could not read the SBOM in "
            "(`ingest_failed`, with its reason) |") in codes
    assert "409 sbom_correction_pending" not in every_text()  # no longer at the send
    helped = CliRunner().invoke(cli.main, ["--help"]).output
    assert "--ingest-wait" in helped
    status_help = " ".join(CliRunner().invoke(cli.status_command, ["--help"]).output.split())
    assert "Exit 3: Jochwacht could not read the upload in" in status_help
