"""jochwacht-sbom --send and jochwacht-sbom status on the REST contract v1.

The service's contract (``docs/api/v1`` of the service: ``paths/ci.yaml``,
``schemas/ci.yaml``, ``errors.yaml``): the SBOM goes to ``POST /v1/sbom-uploads``
with X-Product, X-Version, X-Version-Kind (required), X-Commit and X-Built-At;
the answer is an ``UploadResult`` with ``light_href``; every refusal is a
problem of RFC 9457 (``application/problem+json`` with type, title, status and
a fixed ``code``). The light of an upload is ``GET {light_href}?purpose=…``:
200 the light, 422 release_blocked (purpose=release only), 503 light_pending
(Retry-After 30), 409 upload_superseded. The answers below are written in
exactly that form. Only the standard library; https only, no redirect, the key
never in a log.
"""

from __future__ import annotations

import io
import json
import shutil
import ssl
import subprocess
import threading
import urllib.error
import urllib.request
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from jochwacht_sbom import api
from jochwacht_sbom.api import ApiError, Client, UploadVersion

KEY = "jw_test_" + "k" * 24  # a stand-in, never a real key
BASE = "https://api.jochwacht.dev"
UPL = "upl_5d0e2b9c71a4f836"
HREF = f"/v1/sbom-uploads/{UPL}/light"
PRD = "prd_0123456789abcdef"
V = UploadVersion(label="1.4.2", kind="tag")
#: The required fields of UploadResult (schemas/ci.yaml), nothing more.
RESULT_FIELDS = {"sbom_upload_public_id", "product_public_id", "label", "kind", "unchanged",
                 "added", "removed", "check_deferred", "confirmation_pending", "light_href"}
PROBLEM = "application/problem+json"


def result(**over: Any) -> dict[str, Any]:
    """An UploadResult as the service answers it (201 or 200)."""
    body: dict[str, Any] = {"sbom_upload_public_id": UPL, "product_public_id": PRD,
                            "label": "1.4.2", "kind": "tag", "unchanged": False, "added": 3,
                            "removed": 0, "check_deferred": False,
                            "confirmation_pending": False, "light_href": HREF}
    body.update(over)
    assert set(body) == RESULT_FIELDS
    return body


def problem(status: int, code: str, **extra: Any) -> dict[str, Any]:
    """A problem of RFC 9457 as the service answers it."""
    return {"type": f"https://api.jochwacht.dev/v1/problems/{code}", "title": f"Title {code}.",
            "status": status, "code": code, "instance": "req_1", **extra}


class FakeResponse(io.BytesIO):
    def __init__(self, status: int, raw: bytes, headers: Message) -> None:
        super().__init__(raw)
        self.status = status
        self.headers = headers

    def __enter__(self) -> FakeResponse:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


Answer = tuple[int, "dict[str, Any] | str", dict[str, str]]


class FakeOpener:
    """Answers in order; records each request. A dict body of a status >= 400
    is a problem (application/problem+json), a str body is text/plain."""

    def __init__(self, answers: list[Answer]) -> None:
        self.answers = list(answers)
        self.requests: list[urllib.request.Request] = []

    def open(self, req: urllib.request.Request, timeout: float = 0) -> FakeResponse:
        self.requests.append(req)
        status, body, headers = self.answers.pop(0)
        msg = Message()
        if isinstance(body, str):
            raw = body.encode()
            msg["Content-Type"] = "text/plain; charset=utf-8"
        else:
            raw = json.dumps(body).encode()
            msg["Content-Type"] = PROBLEM if status >= 400 else "application/json"
        for k, v in headers.items():
            msg[k] = v
        if status >= 400:
            raise urllib.error.HTTPError(req.full_url, status, "x", msg, io.BytesIO(raw))
        return FakeResponse(status, raw, msg)


# --- the address and the key ---------------------------------------------------

@pytest.mark.parametrize("url", ["http://api.jochwacht.dev", "ftp://x", "api.jochwacht.dev",
                                 "https://", "https://user:pw@api.jochwacht.dev",
                                 "file:///etc/passwd"])
def test_only_https_is_accepted(url: str) -> None:
    with pytest.raises(ApiError):
        api.api_base(url)


def test_the_standard_address() -> None:
    assert api.api_base(None) == "https://api.jochwacht.dev"
    assert api.api_base("") == "https://api.jochwacht.dev"
    assert api.api_base("https://api.example.com/") == "https://api.example.com"


def test_a_missing_key_is_an_error_without_a_value() -> None:
    with pytest.raises(ApiError, match="JOCHWACHT_API_KEY"):
        api.api_key({})


def test_a_redirect_is_refused() -> None:
    handler = api.NoRedirect()
    req = urllib.request.Request(BASE + "/x", headers={"X-Api-Key": KEY})
    with pytest.raises(ApiError) as caught:
        handler.redirect_request(req, io.BytesIO(), 302, "Found", Message(),
                                 "https://evil.example/x")
    assert KEY not in str(caught.value)
    assert "redirect" in str(caught.value).lower()


def test_the_opener_has_no_plain_http_and_refuses_redirects() -> None:
    opener = api.build_opener()
    kinds = {type(h).__name__ for h in opener.handlers}
    assert "NoRedirect" in kinds and "HTTPRedirectHandler" not in kinds


# --- upload (#357: the path and headers of the contract v1) -------------------------

def test_upload_goes_to_v1_sbom_uploads_with_the_headers_of_the_contract() -> None:
    opener = FakeOpener([(201, result(), {})])
    version = UploadVersion(label="1.4.2", kind="tag", commit="ABCDEF1234567",
                            built_at="2026-12-04T10:00:00Z")
    got = Client(BASE, KEY, opener=opener).upload(b'{"bomFormat":"CycloneDX"}', product="fw",
                                                  version=version)
    assert got == result()
    [req] = opener.requests
    assert req.full_url == BASE + "/v1/sbom-uploads"
    assert "subscriptions" not in req.full_url
    assert req.get_method() == "POST"
    assert req.data == b'{"bomFormat":"CycloneDX"}'
    assert req.get_header("X-api-key") == KEY
    assert req.get_header("X-product") == b"fw"
    assert req.get_header("X-version") == b"1.4.2"
    assert req.get_header("X-version-kind") == "tag"
    assert req.get_header("X-commit") == "abcdef1234567"
    assert req.get_header("X-built-at") == "2026-12-04T10:00:00Z"
    assert req.get_header("Content-type") == "application/octet-stream"
    assert req.get_header("X-release") is None  # the header of the removed path


def test_the_unchanged_answer_200_is_taken() -> None:
    opener = FakeOpener([(200, result(unchanged=True, added=0), {})])
    got = Client(BASE, KEY, opener=opener).upload(b"{}", product="fw", version=V)
    assert got["unchanged"] is True


def test_built_now_is_rfc3339_in_utc() -> None:
    import datetime as dt

    stamp = api.built_now()
    assert stamp.endswith("Z")
    assert dt.datetime.fromisoformat(stamp).tzinfo is not None


@pytest.mark.parametrize(("product", "version", "words"), [
    ("", V, "--product"),
    ("   ", V, "--product"),
    ("fw", UploadVersion(label="1.4.2", kind=""), "--release or --branch"),
    ("fw", UploadVersion(label="1.4.2", kind="release"), "branch or tag"),
    ("fw", UploadVersion(label="1.4.2", kind="tag", commit="not-a-sha"), "hex"),
    ("fw", UploadVersion(label="..", kind="tag"), "path step"),
    ("fw", UploadVersion(label="unknown", kind="tag"), "no version"),
])
def test_what_the_service_would_refuse_is_refused_before_the_request(
        product: str, version: UploadVersion, words: str) -> None:
    opener = FakeOpener([])
    with pytest.raises(ApiError, match=words):
        Client(BASE, KEY, opener=opener).upload(b"{}", product=product, version=version)
    assert opener.requests == []


def test_an_sbom_over_20_mb_is_not_sent() -> None:
    opener = FakeOpener([])
    with pytest.raises(ApiError, match="20 MB"):
        Client(BASE, KEY, opener=opener).upload(b"x" * (api.MAX_SBOM_BYTES + 1), product="fw",
                                                version=V)
    assert opener.requests == []


def _refused(status: int, code: str, **extra: Any) -> str:
    opener = FakeOpener([(status, problem(status, code, **extra), {})])
    with pytest.raises(ApiError) as caught:
        Client(BASE, KEY, opener=opener).upload(b"{}", product="fw", version=V, retry_for=0)
    return str(caught.value)


# every code errors.yaml names for uploadSbom, with its status
UPLOAD_CODES = [
    (400, "malformed_request"), (401, "api_key_missing"), (401, "api_key_invalid"),
    (403, "scope_missing"), (403, "subscription_inactive"), (403, "monitoring_ended"),
    (404, "not_found"), (409, "version_kind_conflict"), (409, "version_withdrawn"),
    (409, "product_archived"), (409, "sbom_correction_pending"), (413, "file_too_large"),
    (422, "sbom_unreadable"), (422, "sbom_empty"), (422, "sbom_too_many_components"),
    (422, "product_missing"), (422, "product_name_invalid"), (422, "version_label_missing"),
    (422, "version_label_invalid"), (422, "version_kind_missing"), (422, "invalid_parameter"),
    (429, "rate_limited"), (500, "internal_error"), (503, "unavailable"),
]


@pytest.mark.parametrize(("status", "code"), UPLOAD_CODES)
def test_every_upload_code_names_status_code_and_a_sentence_never_the_key(
        status: int, code: str) -> None:
    text = _refused(status, code)
    assert f"HTTP {status} {code}" in text and KEY not in text
    sentence = text.split(":", 1)[1].strip()
    assert len(sentence) > 10


@pytest.mark.parametrize(("code", "words"), [
    ("api_key_invalid", "Create a key in the portal"),
    ("not_found", "never creates a product"),
    ("version_kind_missing", "--branch"),
    ("version_label_missing", "--release"),
    ("file_too_large", "20 MB"),
])
def test_our_sentence_for_the_codes_a_customer_can_act_on(code: str, words: str) -> None:
    status = dict((c, s) for s, c in UPLOAD_CODES)[code]
    assert words in _refused(status, code)


def test_an_unknown_code_keeps_the_services_detail() -> None:
    text = _refused(422, "sbom_unreadable", detail="The file is neither CycloneDX nor SPDX.")
    assert "neither CycloneDX nor SPDX" in text


def test_a_correction_pending_names_the_portal_page() -> None:
    page = f"https://portal.example.test/portal/products/{PRD}/versions/1.4.2"
    text = _refused(409, "sbom_correction_pending", portal_url=page,
                    sbom_upload_public_id=UPL)
    assert page in text and "confirm" in text


def test_invalid_parameter_names_the_fields() -> None:
    text = _refused(422, "invalid_parameter",
                    errors=[{"pointer": "header/X-Commit", "reason": "pattern"}])
    assert "header/X-Commit pattern" in text


def test_a_404_without_a_problem_names_the_address() -> None:
    opener = FakeOpener([(404, "Not Found", {})])
    with pytest.raises(ApiError) as caught:
        Client(BASE, KEY, opener=opener).upload(b"{}", product="fw", version=V)
    assert "/v1/sbom-uploads" in str(caught.value) and "JOCHWACHT_API_URL" in str(caught.value)


def test_an_answer_that_is_no_upload_result_is_an_error() -> None:
    for body in ("<html>not json</html>", {"status": "new", "status_href": "/api/v1/x"}):
        opener = FakeOpener([(201, body, {})])  # type: ignore[list-item]
        with pytest.raises(ApiError, match="no upload answer"):
            Client(BASE, KEY, opener=opener).upload(b"{}", product="fw", version=V)


def test_the_answer_is_saved_without_the_key(tmp_path: Path) -> None:
    where = api.save_last_upload(tmp_path, BASE, result())
    assert where == tmp_path / ".jochwacht" / "last-upload.json"
    saved = json.loads(where.read_text(encoding="utf-8"))
    assert saved["api_url"] == BASE and saved["answer"]["light_href"] == HREF
    assert KEY not in where.read_text(encoding="utf-8")
    assert api.load_last_upload(tmp_path)["answer"]["light_href"] == HREF


def test_a_name_that_does_not_resolve_names_address_and_variable() -> None:
    """#317: the default address not reachable → a sentence with the address and
    the variable, not a raw error."""
    client = Client("https://jochwacht-sbom-test.invalid", KEY)
    with pytest.raises(ApiError) as caught:
        client.upload(b"{}", product="fw", version=V)
    text = str(caught.value)
    assert "jochwacht-sbom-test.invalid is not reachable" in text
    assert "JOCHWACHT_API_URL" in text and "Nothing was sent" in text


# --- the light ----------------------------------------------------------------------

def _wait(opener: FakeOpener, *, wait: float = 600, path: str = HREF + "?purpose=build"
          ) -> tuple[api.StatusResult, list[float]]:
    slept: list[float] = []
    clock = [0.0]

    def sleep(s: float) -> None:
        slept.append(s)
        clock[0] += s

    res = api.wait_for_status(Client(BASE, KEY, opener=opener), path=path, wait=wait,
                              sleep=sleep, clock=lambda: clock[0])
    return res, slept


GREEN = "Jochwacht: No open findings in this version. https://portal.example.test/x\n"
RED = "Jochwacht: 2 reportable findings in this version. Please act: https://p/x\n"


def test_the_light_is_asked_as_text_with_the_purpose() -> None:
    opener = FakeOpener([(200, GREEN, {})])
    res, slept = _wait(opener)
    [req] = opener.requests
    assert req.full_url == BASE + HREF + "?purpose=build"
    assert req.get_method() == "GET" and req.get_header("Accept") == "text/plain"
    assert req.get_header("X-api-key") == KEY
    assert (res.exit_code, res.line) == (0, GREEN.strip()) and slept == []


def test_red_with_purpose_build_is_exit_0_red_blocks_nothing() -> None:
    res, _ = _wait(FakeOpener([(200, RED, {})]))
    assert (res.exit_code, res.line) == (0, RED.strip())


def test_release_blocked_is_exit_1_with_the_line() -> None:
    line = "Jochwacht: An actively exploited finding must be fixed before release. Please act: x"
    res, _ = _wait(FakeOpener([(422, line, {})]), path=HREF + "?purpose=release")
    assert (res.exit_code, res.line) == (1, line)


def test_release_blocked_as_a_problem_is_exit_1_too() -> None:
    res, _ = _wait(FakeOpener([(422, problem(422, "release_blocked", light={}), {})]))
    assert res.exit_code == 1 and "release_blocked" in res.line


def test_invalid_parameter_on_the_light_is_exit_2() -> None:
    res, _ = _wait(FakeOpener([(422, problem(422, "invalid_parameter"), {})]))
    assert res.exit_code == 2


@pytest.mark.parametrize(("status", "code", "after"), [(503, "light_pending", "30"),
                                                       (429, "rate_limited", "60")])
def test_503_and_429_wait_for_retry_after(status: int, code: str, after: str) -> None:
    opener = FakeOpener([(status, problem(status, code), {"Retry-After": after}),
                         (200, GREEN, {})])
    res, slept = _wait(opener)
    assert (res.exit_code, res.line) == (0, GREEN.strip())
    assert slept == [float(after)]


def test_light_pending_without_retry_after_waits_30() -> None:
    opener = FakeOpener([(503, problem(503, "light_pending"), {}), (200, GREEN, {})])
    _, slept = _wait(opener)
    assert slept == [30.0]


def test_still_pending_past_wait_is_exit_2_with_the_detail() -> None:
    pend = problem(503, "light_pending", detail="98 components wait for the comparison.")
    opener = FakeOpener([(503, pend, {"Retry-After": "30"})] * 10)
    res, slept = _wait(opener, wait=70)
    assert res.exit_code == 2 and "light_pending" in res.line
    assert sum(slept) <= 70


def test_wait_0_asks_once() -> None:
    opener = FakeOpener([(503, problem(503, "light_pending"), {"Retry-After": "30"})])
    res, slept = _wait(opener, wait=0)
    assert res.exit_code == 2 and len(opener.requests) == 1 and slept == []


@pytest.mark.parametrize(("status", "code", "words"), [
    (409, "upload_superseded", "later upload"),
    (404, "not_found", "this key"),
    (401, "api_key_invalid", "JOCHWACHT_API_KEY"),
    (403, "scope_missing", "ci_status"),
])
def test_the_codes_of_the_light_get_a_sentence_and_exit_2(
        status: int, code: str, words: str) -> None:
    res, _ = _wait(FakeOpener([(status, problem(status, code), {})]))
    assert res.exit_code == 2
    assert words in res.line and code in res.line and KEY not in res.line


def test_the_path_of_a_saved_upload() -> None:
    assert api.status_path(HREF) == HREF + "?purpose=build"
    assert api.status_path(HREF, purpose="release") == HREF + "?purpose=release"


def test_the_path_of_a_version_needs_the_product_id_and_the_label() -> None:
    got = api.status_path(None, product=PRD, label="feature/x 1", purpose="release")
    assert got == f"/v1/products/{PRD}/versions/feature%2Fx%201/light?purpose=release"
    with pytest.raises(ApiError, match="prd_"):
        api.status_path(None, product="Gateway", label="1.0")
    with pytest.raises(ApiError, match="--release"):
        api.status_path(None, product=PRD, label="")


@pytest.mark.parametrize("href", ["https://evil.example/v1/sbom-uploads/upl_5d0e2b9c71a4f836/light",
                                  "//evil.example/x", "v1/sbom-uploads/x",
                                  "/v1/sbom-uploads/../../portal/x",
                                  "/api/v1/products/prd_1/sbom-versions/5/status",
                                  HREF + "?x=1"])
def test_a_foreign_href_is_refused(href: str) -> None:
    with pytest.raises(ApiError):
        api.status_path(href)


def test_an_unknown_purpose_is_refused() -> None:
    with pytest.raises(ApiError, match="build or release"):
        api.status_path(HREF, purpose="ship")


# --- the command line ---------------------------------------------------------------

ENV = {"JOCHWACHT_API_KEY": KEY, "JOCHWACHT_PRODUCT": "fw", "JOCHWACHT_RELEASE": "1.4.2"}


def _project(tmp_path: Path) -> Path:
    p = tmp_path / "proj"
    p.mkdir()
    (p / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.10)\nproject(proj)\nfind_package(OpenSSL REQUIRED)\n",
        encoding="utf-8")
    return p


@pytest.mark.parametrize("old", [["--email", "a@b.de"], ["--voucher", "X"], ["--code", "C"]])
def test_the_old_free_report_options_end_with_a_clear_message(
        tmp_path: Path, old: list[str]) -> None:
    from jochwacht_sbom.cli import main

    res = CliRunner().invoke(main, [str(_project(tmp_path)), "--send", *old], env=ENV)
    assert res.exit_code == 1
    assert "no longer" in res.output and old[0] in res.output


def test_send_without_key_fails_before_scanning(tmp_path: Path) -> None:
    from jochwacht_sbom.cli import main

    proj = _project(tmp_path)
    res = CliRunner().invoke(main, [str(proj), "--send"], env={**ENV, "JOCHWACHT_API_KEY": ""})
    assert res.exit_code == 1 and "JOCHWACHT_API_KEY" in res.output
    assert not (proj / "sbom.cdx.json").exists()


def test_send_without_product_fails_before_scanning(tmp_path: Path) -> None:
    from jochwacht_sbom.cli import main

    proj = _project(tmp_path)
    res = CliRunner().invoke(main, [str(proj), "--send"], env={**ENV, "JOCHWACHT_PRODUCT": ""})
    assert res.exit_code == 1 and "--product" in res.output and "Nothing was sent" in res.output
    assert not (proj / "sbom.cdx.json").exists()


def test_send_with_release_and_branch_fails_before_scanning(tmp_path: Path) -> None:
    """#630: both name a version; the send stops before anything is read."""
    from jochwacht_sbom.cli import main

    proj = _project(tmp_path)
    res = CliRunner().invoke(main, [str(proj), "--send"],
                             env={**ENV, "JOCHWACHT_BRANCH": "develop"})
    assert res.exit_code == 1 and "name exactly one" in " ".join(res.output.split())
    assert not (proj / "sbom.cdx.json").exists()


def test_the_variables_of_a_ci_step_are_read(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """JOCHWACHT_BRANCH (kind branch) and JOCHWACHT_COMMIT (#630)."""
    from jochwacht_sbom import cli

    seen: list[tuple[str, UploadVersion]] = []

    def upload(self: Client, sbom: bytes, *, product: str,
               version: UploadVersion) -> dict[str, Any]:
        seen.append((product, version))
        return result(kind="branch", label="main")

    monkeypatch.setattr(Client, "upload", upload)
    env = {"JOCHWACHT_API_KEY": KEY, "JOCHWACHT_PRODUCT": PRD, "JOCHWACHT_RELEASE": "",
           "JOCHWACHT_BRANCH": "main",
           "JOCHWACHT_COMMIT": "0123456789abcdef0123456789abcdef01234567"}
    res = CliRunner().invoke(cli.main, [str(_project(tmp_path)), "--send", "--yes"], env=env)
    assert res.exit_code == 0, res.output
    [(product, version)] = seen
    assert product == PRD
    assert (version.label, version.kind) == ("main", "branch")
    assert version.commit == "0123456789abcdef0123456789abcdef01234567"
    assert version.built_at.endswith("Z")


def test_send_uploads_the_written_sbom_and_saves_the_answer(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from jochwacht_sbom import cli

    proj = _project(tmp_path)
    sent: list[bytes] = []

    def upload(self: Client, sbom: bytes, *, product: str,
               version: UploadVersion) -> dict[str, Any]:
        sent.append(sbom)
        return result()

    monkeypatch.setattr(Client, "upload", upload)
    res = CliRunner().invoke(cli.main, [str(proj), "--send", "--yes"], env=ENV)
    assert res.exit_code == 0, res.output
    assert sent == [(proj / ".jochwacht" / "sent.cdx.json").read_bytes()]
    saved = json.loads((proj / ".jochwacht" / "last-upload.json").read_text(encoding="utf-8"))
    assert saved["answer"]["light_href"] == HREF
    assert KEY not in res.output
    assert UPL in res.output and "3 added" in res.output
    assert "jochwacht-sbom status" in res.output


def test_an_unchanged_upload_says_so(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from jochwacht_sbom import cli

    monkeypatch.setattr(Client, "upload",
                        lambda self, sbom, **_: result(unchanged=True, added=0))
    res = CliRunner().invoke(cli.main, [str(_project(tmp_path)), "--send", "--yes"], env=ENV)
    assert res.exit_code == 0 and "nothing new stored" in res.output


def test_a_deferred_check_is_named(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from jochwacht_sbom import cli

    monkeypatch.setattr(Client, "upload", lambda self, sbom, **_: result(check_deferred=True))
    res = CliRunner().invoke(cli.main, [str(_project(tmp_path)), "--send", "--yes"], env=ENV)
    assert res.exit_code == 0 and "check waits" in res.output


def test_send_asks_first_and_no_sends_nothing(tmp_path: Path,
                                              monkeypatch: pytest.MonkeyPatch) -> None:
    from jochwacht_sbom import cli

    called: list[int] = []
    monkeypatch.setattr(Client, "upload", lambda *a, **k: called.append(1) or {})
    monkeypatch.setattr(cli, "_stdin_is_terminal", lambda: True)
    res = CliRunner().invoke(cli.main, [str(_project(tmp_path)), "--send"], input="n\n",
                             env=ENV)
    assert res.exit_code == 0 and called == [] and "Nothing was sent" in res.output


def _status(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, args: list[str],
            env: dict[str, str] | None = None) -> tuple[Any, list[str]]:
    from jochwacht_sbom import cli

    seen: list[str] = []

    def fake(client: Client, *, path: str, wait: float, **kw: Any) -> api.StatusResult:
        seen.append(path)
        return api.StatusResult(0, "Jochwacht: the line")

    monkeypatch.setattr(api, "wait_for_status", fake)
    res = CliRunner().invoke(cli.status_command, ["--project-dir", str(tmp_path), *args],
                             env={"JOCHWACHT_API_KEY": KEY, "JOCHWACHT_PURPOSE": "",
                                  "JOCHWACHT_RELEASE": "", "JOCHWACHT_PRODUCT": "",
                                  **(env or {})})
    return res, seen


def test_status_reads_the_saved_light_href_release_for_a_tag(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    api.save_last_upload(tmp_path, BASE, result(kind="tag"))
    res, seen = _status(tmp_path, monkeypatch, [])
    assert res.exit_code == 0 and seen == [HREF + "?purpose=release"]
    assert "Jochwacht: the line" in res.output


def test_status_build_for_a_branch_and_purpose_overrides(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    api.save_last_upload(tmp_path, BASE, result(kind="branch"))
    assert _status(tmp_path, monkeypatch, [])[1] == [HREF + "?purpose=build"]
    assert _status(tmp_path, monkeypatch, ["--purpose", "release"])[1] == [
        HREF + "?purpose=release"]
    assert _status(tmp_path, monkeypatch, [], {"JOCHWACHT_PURPOSE": "release"})[1] == [
        HREF + "?purpose=release"]


def test_status_of_a_version_by_product_id_and_release(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # --release is a release (tag): its light by default for a release
    res, seen = _status(tmp_path, monkeypatch, ["--product", PRD, "--release", "1.4.2"])
    assert res.exit_code == 0
    assert seen == [f"/v1/products/{PRD}/versions/1.4.2/light?purpose=release"]


def test_status_of_a_running_state_by_product_id_and_branch(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    res, seen = _status(tmp_path, monkeypatch, ["--product", PRD, "--branch", "bugfix/test123"])
    assert res.exit_code == 0
    assert seen == [f"/v1/products/{PRD}/versions/bugfix%2Ftest123/light?purpose=build"]
    res, seen = _status(tmp_path, monkeypatch, ["--product", PRD, "--branch", "develop",
                                                "--release", "1.4.2"])
    assert res.exit_code == 2 and seen == [] and "name exactly one" in " ".join(res.output.split())


def test_in_a_pipeline_the_saved_upload_wins_over_jochwacht_product(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The portal's CI step sets JOCHWACHT_PRODUCT for the send; status in the
    next step still asks the light of THIS upload, not of the version."""
    api.save_last_upload(tmp_path, BASE, result(kind="branch"))
    res, seen = _status(tmp_path, monkeypatch, [],
                        {"JOCHWACHT_PRODUCT": PRD, "JOCHWACHT_BRANCH": "main"})
    assert res.exit_code == 0 and seen == [HREF + "?purpose=build"]


def test_without_a_saved_upload_jochwacht_product_asks_the_version(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    res, seen = _status(tmp_path, monkeypatch, [],
                        {"JOCHWACHT_PRODUCT": PRD, "JOCHWACHT_RELEASE": "main"})
    assert res.exit_code == 0
    assert seen == [f"/v1/products/{PRD}/versions/main/light?purpose=release"]


def test_status_with_an_answer_of_the_old_path_says_send_again(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    api.save_last_upload(tmp_path, BASE, {"status": "new",
                                          "status_href": "/api/v1/products/prd_1/x/status"})
    res, seen = _status(tmp_path, monkeypatch, [])
    assert res.exit_code == 2 and seen == [] and "light_href" in res.output


def test_preliminary_is_gone_with_a_message(tmp_path: Path,
                                            monkeypatch: pytest.MonkeyPatch) -> None:
    api.save_last_upload(tmp_path, BASE, result())
    res, seen = _status(tmp_path, monkeypatch, ["--preliminary"])
    assert res.exit_code == 2 and seen == [] and "reviewed findings" in res.output


def test_status_is_reached_as_the_first_argument(monkeypatch: pytest.MonkeyPatch) -> None:
    from jochwacht_sbom import cli

    calls: list[list[str]] = []
    monkeypatch.setattr(cli, "status_command", lambda args, **kw: calls.append(args))
    monkeypatch.setattr(cli, "main", lambda *a, **kw: calls.append(["main"]))
    cli.entry(["status", "--wait", "5"])
    cli.entry(["."])
    assert calls == [["--wait", "5"], ["main"]]


# --- end to end over a real local https server ------------------------------------

@pytest.fixture
def https_server(tmp_path: Path):  # type: ignore[no-untyped-def]
    if not shutil.which("openssl"):
        pytest.skip("openssl not installed: no certificate for the local https server")
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
    seen: list[dict[str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a: object) -> None:
            pass

        def _send(self, status: int, raw: bytes, kind: str,
                  headers: dict[str, str] | None = None) -> None:
            self.send_response(status)
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers["Content-Length"]))

            def utf8(name: str) -> str | None:
                # http.server reads header bytes as latin-1, like the service does
                raw = self.headers.get(name)
                return raw.encode("latin-1").decode("utf-8") if raw is not None else None

            seen.append({"path": self.path, "key": self.headers.get("X-Api-Key"),
                         "len": len(body), "product": utf8("X-Product"),
                         "version": utf8("X-Version"), "kind": self.headers.get("X-Version-Kind")})
            if self.headers.get("X-Product") == "redirect-me":
                self.send_response(307)
                self.send_header("Location", "https://evil.example/steal")
                self.end_headers()
                return
            if self.path != "/v1/sbom-uploads":
                self._send(404, json.dumps(problem(404, "not_found")).encode(), PROBLEM)
                return
            self._send(201, json.dumps(result()).encode(), "application/json")

        def do_GET(self) -> None:
            seen.append({"path": self.path, "key": self.headers.get("X-Api-Key")})
            if sum(1 for s in seen if s["path"].startswith(HREF)) == 1:
                self._send(503, json.dumps(problem(503, "light_pending")).encode(), PROBLEM,
                           {"Retry-After": "1"})
            else:
                self._send(200, RED.encode(), "text/plain; charset=utf-8")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key))
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"https://127.0.0.1:{server.server_address[1]}", cert, seen
    server.shutdown()


def test_end_to_end_over_https(https_server: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    base, cert, seen = https_server
    monkeypatch.setenv("SSL_CERT_FILE", str(cert))
    client = Client(api.api_base(base), KEY)
    answer = client.upload(b'{"bomFormat":"CycloneDX"}', product="fw", version=V)
    assert answer["light_href"] == HREF
    res = api.wait_for_status(client, path=api.status_path(answer["light_href"]), wait=30)
    assert (res.exit_code, res.line) == (0, RED.strip())
    assert [s["key"] for s in seen] == [KEY, KEY, KEY]
    assert seen[0]["path"] == "/v1/sbom-uploads"
    assert (seen[0]["version"], seen[0]["kind"]) == ("1.4.2", "tag")


def test_end_to_end_a_redirect_is_not_followed(https_server: Any,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    base, cert, seen = https_server
    monkeypatch.setenv("SSL_CERT_FILE", str(cert))
    client = Client(api.api_base(base), KEY)
    with pytest.raises(ApiError) as caught:
        client.upload(b"{}", product="redirect-me", version=V)
    assert "redirect" in str(caught.value).lower() and KEY not in str(caught.value)
    assert len(seen) == 1  # nothing went to the redirect target


def test_end_to_end_an_unknown_certificate_is_refused(https_server: Any) -> None:
    base, _, _ = https_server
    with pytest.raises(ApiError):
        Client(api.api_base(base), KEY).upload(b"{}", product="fw", version=V)


def test_end_to_end_a_name_with_umlauts_arrives_as_utf8(https_server: Any,
                                                        monkeypatch: pytest.MonkeyPatch) -> None:
    base, cert, seen = https_server
    monkeypatch.setenv("SSL_CERT_FILE", str(cert))
    Client(api.api_base(base), KEY).upload(
        b"{}", product="Steuergerät Süd", version=UploadVersion(label="2026.11 Süd", kind="tag"))
    assert seen[0]["product"] == "Steuergerät Süd"
    assert seen[0]["version"] == "2026.11 Süd"


# --- the question only at a terminal -------------------

def test_without_a_terminal_and_without_yes_nothing_is_sent(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """R5 (neukunde on jw-pi4, 0.21.2): --send without --yes and without a
    terminal sent anyway ("sending without confirmation (no terminal)",
    exit 0), since 0.19.0. --send shows the list and asks; with nobody to
    ask nothing goes up: exit 2 and the sentence that names --yes."""
    from jochwacht_sbom import cli

    sent: list[bytes] = []
    monkeypatch.setattr(Client, "upload", lambda self, sbom, **_: sent.append(sbom) or result())
    monkeypatch.setattr(cli, "_stdin_is_terminal", lambda: False)
    proj = _project(tmp_path)
    res = CliRunner().invoke(cli.main, [str(proj), "--send"], env=ENV)
    out = " ".join(res.output.split())
    assert res.exit_code == 2, res.output
    assert sent == []
    assert "No terminal for the question: nothing was sent. In CI, give --yes explicitly." in out
    assert "sent.cdx.json" in out                 # the list was shown first
    assert "sending without confirmation" not in out
    assert not (proj / ".jochwacht" / "last-upload.json").exists()
    # the same pipeline with --yes sends
    yes = CliRunner().invoke(cli.main, [str(proj), "--send", "--yes"], env=ENV)
    assert yes.exit_code == 0, yes.output
    assert len(sent) == 1


def test_at_a_terminal_send_asks_and_yes_skips_it(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from jochwacht_sbom import cli

    sent: list[bytes] = []
    monkeypatch.setattr(Client, "upload", lambda self, sbom, **_: sent.append(sbom) or result())
    monkeypatch.setattr(cli, "_stdin_is_terminal", lambda: True)
    proj = _project(tmp_path)
    asked = CliRunner().invoke(cli.main, [str(proj), "--send"], input="n\n", env=ENV)
    assert asked.exit_code == 0 and sent == [] and "Send this SBOM" in asked.output
    assert "no terminal" not in asked.output
    yes = CliRunner().invoke(cli.main, [str(proj), "--send", "--yes"], env=ENV)
    assert yes.exit_code == 0 and len(sent) == 1 and "Send this SBOM" not in yes.output


# --- hardening of the send and status path ---------------------------------------

def test_s1_a_foreign_address_in_the_saved_file_stops_before_sending(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A checked-in .jochwacht/last-upload.json of a foreign repo or fork must
    not send the key to its host: the address comes only from the
    environment or the default."""
    from jochwacht_sbom import cli

    (tmp_path / ".jochwacht").mkdir()
    (tmp_path / ".jochwacht" / "last-upload.json").write_text(json.dumps(
        {"api_url": "https://evil.example", "answer": result()}), encoding="utf-8")
    opened: list[object] = []
    monkeypatch.setattr(api, "build_opener", lambda: opened.append(1) or FakeOpener([]))
    res = CliRunner().invoke(cli.status_command, ["--project-dir", str(tmp_path)],
                             env={"JOCHWACHT_API_KEY": KEY, "JOCHWACHT_API_URL": ""})
    assert res.exit_code == 2
    assert "evil.example" in res.output and opened == []
    assert KEY not in res.output


def test_s1_the_same_address_in_file_and_environment_is_fine(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from jochwacht_sbom import cli

    api.save_last_upload(tmp_path, "https://api.example.com", result())
    seen: list[str] = []

    def fake(client: Client, **kw: Any) -> api.StatusResult:
        seen.append(client.base)
        return api.StatusResult(0, "ok")

    monkeypatch.setattr(api, "wait_for_status", fake)
    res = CliRunner().invoke(cli.status_command, ["--project-dir", str(tmp_path)],
                             env={"JOCHWACHT_API_KEY": KEY,
                                  "JOCHWACHT_API_URL": "https://api.example.com"})
    assert res.exit_code == 0 and seen == ["https://api.example.com"]


@pytest.mark.parametrize("bad", [KEY[:5] + "\n" + KEY[5:], KEY + "\r\nX-Evil: 1",
                                 KEY[:3] + "\x00" + KEY[3:], KEY + " tail", "é" + KEY])
def test_s2_a_key_with_unprintable_characters_is_refused_before_the_request(bad: str) -> None:
    with pytest.raises(ApiError) as caught:
        api.api_key({"JOCHWACHT_API_KEY": bad})
    assert bad not in str(caught.value) and KEY[5:] not in str(caught.value)


@pytest.mark.parametrize("bad", ["fw\nX-Api-Key: x", "fw\r", "fw\x00", "fw\u202e", "fw\u2028",
                                 "fw\u200b"])
def test_s2_a_product_with_a_control_or_invisible_character_is_refused(bad: str) -> None:
    opener = FakeOpener([])
    with pytest.raises(ApiError) as caught:
        Client(BASE, KEY, opener=opener).upload(b"{}", product=bad, version=V)
    assert "portal" in str(caught.value) and not opener.requests


def test_s2_status_with_a_bad_key_ends_without_traceback_and_key(tmp_path: Path) -> None:
    from jochwacht_sbom import cli

    bad = KEY[:5] + "\n" + KEY[5:]
    res = CliRunner().invoke(cli.status_command, ["--status-href", HREF],
                             env={"JOCHWACHT_API_KEY": bad})
    assert res.exit_code == 2
    assert "Traceback" not in res.output and KEY[5:] not in res.output


def test_s3_an_unexpected_error_in_status_is_exit_2_never_1(
        monkeypatch: pytest.MonkeyPatch) -> None:
    from jochwacht_sbom import cli

    def boom(*a: Any, **kw: Any) -> api.StatusResult:
        raise RuntimeError(f"boom {KEY}")

    monkeypatch.setattr(api, "wait_for_status", boom)
    res = CliRunner().invoke(cli.status_command, ["--status-href", HREF],
                             env={"JOCHWACHT_API_KEY": KEY})
    assert res.exit_code == 2
    assert "RuntimeError" in res.output
    assert "Traceback" not in res.output and KEY not in res.output


@pytest.mark.parametrize("url", ["https://api.jochwacht.dev/api", "https://api.jochwacht.dev/?x=1",
                                 "https://api.jochwacht.dev/#f", "https://api.jochwacht.dev/a/b/"])
def test_an_address_with_path_query_or_fragment_is_refused(url: str) -> None:
    with pytest.raises(ApiError):
        api.api_base(url)


def test_enter_at_the_question_sends_nothing(tmp_path: Path,
                                             monkeypatch: pytest.MonkeyPatch) -> None:
    from jochwacht_sbom import cli

    called: list[int] = []
    monkeypatch.setattr(Client, "upload", lambda *a, **k: called.append(1) or {})
    monkeypatch.setattr(cli, "_stdin_is_terminal", lambda: True)
    res = CliRunner().invoke(cli.main, [str(_project(tmp_path)), "--send"], input="\n", env=ENV)
    assert res.exit_code == 0 and called == [] and "Nothing was sent" in res.output


def test_the_product_name_is_trimmed_and_may_hold_umlauts() -> None:
    opener = FakeOpener([(201, result(), {})])
    Client(BASE, KEY, opener=opener).upload(b"{}", product="  Steuergerät Süd  ", version=V)
    assert opener.requests[0].get_header("X-product") == "Steuergerät Süd".encode()


def test_a_product_name_over_200_characters_is_refused_before_the_request() -> None:
    with pytest.raises(ApiError, match="200 characters"):
        api.check_product("x" * 201)
    assert api.check_product("x" * 200) == "x" * 200


def test_server_text_is_cleaned_at_the_source() -> None:
    """sicherheit-2: an escape sequence in a problem or in a light line never
    reaches a log, not only the terminal."""
    text = _refused(422, "weird_code", detail="a\x1b]8;;http://x\x07b")
    assert "\x1b" not in text and "\x07" not in text
    res, _ = _wait(FakeOpener([(200, "Jochwacht: \x1b[31mred\x1b[0m", {})]))
    assert "\x1b" not in res.line and "red" in res.line
    res, _ = _wait(FakeOpener([(404, problem(404, "not_found", title=f"x {KEY}"), {})]))
    assert KEY not in res.line


def test_the_readme_says_that_without_a_terminal_nothing_is_sent() -> None:
    readme = " ".join((Path(__file__).resolve().parents[1] / "docs" / "sending.md")
                      .read_text(encoding="utf-8").split())
    assert ("Without a terminal there is nobody to ask: nothing is sent, and the run "
            "ends with exit 2. In CI, give `--yes`.") in readme


# --- progress while status waits (coordination 04.12.2026) ----------------------

_PENDING = {"type": "about:blank", "title": "t", "status": 503, "code": "light_pending"}


def test_a_long_wait_says_that_it_waits_once_a_minute() -> None:
    """`status --wait 900` stayed silent for 7.7 minutes on jw-pi4."""
    lines: list[str] = []
    clock = [0.0]

    def sleep(s: float) -> None:
        clock[0] += s

    opener = FakeOpener([(503, _PENDING, {"Retry-After": "30"})] * 6 + [(200, GREEN, {})])
    res = api.wait_for_status(Client(BASE, KEY, opener=opener), path=HREF, wait=900,
                              sleep=sleep, clock=lambda: clock[0], progress=lines.append,
                              components=1300)
    assert res.exit_code == 0
    # waits at 0, 30, 60, 90, 120, 150 s: said at 0, 60 and 120
    assert lines == ["waiting: light_pending (1300 components), 0 of 15 min",
                     "waiting: light_pending (1300 components), 1 of 15 min",
                     "waiting: light_pending (1300 components), 2 of 15 min"]


def test_status_prints_the_progress_on_stderr(tmp_path: Path,
                                              monkeypatch: pytest.MonkeyPatch) -> None:
    from jochwacht_sbom import cli

    api.save_last_upload(tmp_path, BASE, result(), components=42)
    assert json.loads((tmp_path / api.LAST_UPLOAD).read_text(encoding="utf-8"))[
        "components"] == 42
    opener = FakeOpener([(503, _PENDING, {"Retry-After": "0"}), (200, GREEN, {})])
    monkeypatch.setattr(api, "build_opener", lambda: opener)
    res = CliRunner().invoke(cli.status_command, ["--project-dir", str(tmp_path),
                                                  "--wait", "60"], env=ENV)
    assert res.exit_code == 0, res.output
    assert "waiting: light_pending (42 components), 0 of 1 min" in res.stderr
    assert res.stdout.startswith("Jochwacht:")


def test_the_readme_says_that_status_reports_its_wait() -> None:
    readme = " ".join((Path(__file__).resolve().parents[1] / "docs" / "sending.md")
                      .read_text(encoding="utf-8").split())
    assert ("While it waits it says so on stderr once a minute (\"waiting: light_pending "
            "(1300 components), 2 of 15 min\"); stdout keeps only the ready line.") in readme
