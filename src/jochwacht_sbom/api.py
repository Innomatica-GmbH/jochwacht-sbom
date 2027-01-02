"""Send the SBOM to Jochwacht and read the light of its version (stdlib only).

In the upload step the customer chooses our collector or an own SBOM sent with
curl. This is the collector's way, on the REST contract v1 of the service
(``docs/api/v1`` of the service, ``paths/ci.yaml``): the SBOM goes to
``POST /v1/sbom-uploads`` with the headers X-Product, X-Version,
X-Version-Kind, X-Commit and X-Built-At; the answer (``UploadResult``) names
``light_href``, the light of THIS upload, and is kept in
``.jochwacht/last-upload.json``. ``jochwacht-sbom status`` asks that light:
200 the light, 422 ``release_blocked`` (only with purpose=release), 503
``light_pending`` and 429 ``rate_limited`` asked again after Retry-After, 409
``upload_superseded`` when a later upload of the version replaced this one.
The upload itself is sent again after a 503, a 429 or a connection closed before
the answer, for at most five minutes.
Under #407 the answer says the upload is accepted and names its state:
``ingesting``, ``ingested`` or ``ingest_failed`` (with a reason); ``--send``
asks ``GET /v1/sbom-uploads/upl_…`` until it is read in, and ``status`` waits
over ``ingesting`` as over ``light_pending``.
Every refusal is a problem of RFC 9457 with a fixed ``code``.

The rules of the curl line hold here too: https only, no redirect is
followed, the key comes from the environment and is never printed, logged,
saved or part of an address.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import http.client
import json
import os
import random
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from jochwacht_sbom import __version__
from jochwacht_sbom.send_input import (  # noqa: F401 — the names api.* has always had
    _NAME_FORBIDDEN,
    _PRODUCT_NAME_MAX,
    _RELEASE_LABEL_MAX,
    BRANCH_ENV,
    COMMIT_ENV,
    KINDS,
    PRODUCT_ENV,
    RELEASE_ENV,
    ApiError,
    UploadVersion,
    _clean,
    check_commit,
    check_kind,
    check_product,
    check_release,
)

DEFAULT_API_URL = "https://api.jochwacht.dev"
KEY_ENV = "JOCHWACHT_API_KEY"
URL_ENV = "JOCHWACHT_API_URL"
#: purpose of the light: build (never refused) or release (422 release_blocked).
PURPOSE_ENV = "JOCHWACHT_PURPOSE"
PURPOSES = ("build", "release")
UPLOAD_PATH = "/v1/sbom-uploads"
#: The light of a version (contract v1 ``light``): the product by its id only.
VERSION_LIGHT_PATH = "/v1/products/{product}/versions/{label}/light"
LAST_UPLOAD = Path(".jochwacht") / "last-upload.json"
#: The service's limit for one SBOM (errors.yaml file_too_large, both upload ways).
MAX_SBOM_BYTES = 20 * 1024 * 1024

_TIMEOUT_SECONDS = 300
_RETRY_DEFAULT = {503: 30.0, 429: 60.0}
#: ``--send`` starts its last try at most this many seconds after the first.
UPLOAD_RETRY_SECONDS = 300.0
#: A key is printable ASCII without blanks. Checked before any request: a line
#: break in a header value would make the HTTP library fail with the value in
#: its message.
_KEY_FORM = re.compile(r"[\x21-\x7e]+")
_PRODUCT_ID = re.compile(r"prd_[0-9A-Za-z]{16,26}")
#: The light of an upload, as the service writes light_href.
_LIGHT_HREF = re.compile(r"/v1/sbom-uploads/upl_[0-9A-Za-z]{16,26}/light")
_UPLOAD_ID = re.compile(r"upl_[0-9A-Za-z]{16,26}")
#: The status of an upload, as the service writes status_href (#407).
_STATUS_HREF = re.compile(r"/v1/sbom-uploads/upl_[0-9A-Za-z]{16,26}")

#: The states of an upload (#407, contract of Backend 04.12.2026, confirmed by
#: the coordination): POST /v1/sbom-uploads answers 201 with ``upl_…``,
#: ``state``, ``status_href`` and ``light_href``, never with the result;
#: ``unchanged``, ``replaced``, ``added``, ``removed``,
#: ``confirmation_pending`` and ``check_deferred`` come from GET status_href
#: once the state is ``ingested``. An answer without a state is the contract
#: before #407: it already holds the result.
INGESTING = "ingesting"
INGESTED = "ingested"
INGEST_FAILED = "ingest_failed"
#: The light's code while the upload is still read in (503, Retry-After 5).
UPLOAD_INGESTING = "upload_ingesting"
#: Exit code of ``--send`` and ``status`` when the service accepted the upload
#: but could not read it in (#407); the SBOM in force stays monitored.
EXIT_INGEST_FAILED = 3


def api_base(value: str | None) -> str:
    """The address of the API: https only, no user part, no trailing slash."""
    url = (value or "").strip() or DEFAULT_API_URL
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        msg = f"{URL_ENV} must be an https address (got {parts.scheme or 'no'} scheme)."
        raise ApiError(msg)
    if parts.username or parts.password:
        msg = f"{URL_ENV} must not carry a user or password."
        raise ApiError(msg)
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        msg = f"{URL_ENV} must be the bare address of the API, without a path or query."
        raise ApiError(msg)
    return url.rstrip("/")


def api_key(environ: Mapping[str, str] | None = None) -> str:
    """The key from the environment — never from the command line."""
    key = (os.environ if environ is None else environ).get(KEY_ENV, "").strip()
    if not key:
        msg = (f"The API key of your subscription is missing: set the environment variable "
               f"{KEY_ENV} (create the key in the portal; never pass it on the command line).")
        raise ApiError(msg)
    if not _KEY_FORM.fullmatch(key):
        msg = (f"{KEY_ENV} holds characters a key never has (a line break, a blank or a "
               f"control character); copy the key from the portal again.")
        raise ApiError(msg)
    return key


#: Our sentence per code of the upload (errors.yaml); every other code keeps
#: the service's fixed title.
_UPLOAD_SENTENCES = {
    "api_key_missing": f"No API key was sent. Set {KEY_ENV} (never on the command line).",
    "api_key_invalid": (f"The API key is unknown or revoked. Create a key in the portal and "
                        f"set {KEY_ENV}."),
    "scope_missing": ("This API key may not upload SBOMs. Use a CI key with the scope "
                      "sbom_upload, or extend the key in the portal."),
    "subscription_inactive": "The subscription is not active. Check it in the portal.",
    "monitoring_ended": "The monitoring of this subscription has ended.",
    "not_found": (f"This product does not exist for your key. Create it in the portal, or "
                  f"check --product or {PRODUCT_ENV} (its id prd_… or its name as in the "
                  f"portal); the upload never creates a product."),
    "product_missing": f"The product is not named. Name it with --product or {PRODUCT_ENV}.",
    "product_name_invalid": (f"The product name is longer than {_PRODUCT_NAME_MAX} characters "
                             "or holds a control character. Copy it from the portal again."),
    "version_label_missing": ("The version is not named. Name it with --release (for "
                              "example 3.3.3) or --branch (for example develop)."),
    "version_label_invalid": (f"The version label is not valid (empty, longer than "
                              f"{_RELEASE_LABEL_MAX} characters, a path step or a control "
                              f"character). Choose another in --release or --branch."),
    "version_kind_missing": ("The kind of the version is not named. Name the version "
                             "with --release (a release) or --branch (a running state)."),
    "version_kind_conflict": ("This version exists with the other kind: a release "
                              "(--release) and a running state (--branch) cannot share a "
                              "label. Use the option it has, or another label."),
    "version_withdrawn": "This version is withdrawn. Restore it in the portal first.",
    "product_archived": "This product is archived. Take it up again in the portal first.",
    "sbom_correction_pending": ("The SBOM changes a release in the field and waits for a "
                                "person to confirm it in the portal; the SBOM in force stays "
                                "monitored until then."),
    "file_too_large": "The SBOM is larger than 20 MB.",
    "sbom_too_many_components": "The SBOM has more than 10 000 components.",
    "rate_limited": "Too many calls with this key; wait a minute and send again.",
}


def _problem(raw: bytes) -> dict[str, Any]:
    """The problem of RFC 9457 as a dict, {} when the body is none."""
    try:
        body = json.loads(raw.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return {}
    return body if isinstance(body, dict) else {}


def _retry_after(headers: Any) -> float | None:
    """Seconds of a Retry-After header, None without a usable one."""
    value = headers.get("Retry-After") if headers is not None else None
    if not value:
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        return None


def _refusal_text(raw: bytes, key: str, sentences: Mapping[str, str]) -> tuple[str, str]:
    """``(code, sentence)`` of a refusal, the key removed, cleaned at the source
    (sicherheit-2): no escape sequence reaches a log."""
    problem = _problem(raw)
    code = _clean(problem.get("code") or "")[:64]
    sentence = sentences.get(code) or _clean(
        problem.get("detail") or problem.get("title") or "")[:300]
    if not problem:
        sentence = _clean(raw.decode("utf-8", errors="replace")[:200])
    where = problem.get("portal_url")
    if isinstance(where, str) and where.startswith("https://"):
        sentence += f" {_clean(where)[:300]}"
    fields = problem.get("errors")
    if code == "invalid_parameter" and isinstance(fields, list):
        named = [_clean(f.get("pointer", "")) + " " + _clean(f.get("reason", ""))
                 for f in fields[:5] if isinstance(f, dict)]
        if named:
            sentence += " (" + "; ".join(n.strip() for n in named) + ")"
    return _redact(code, key), _redact(sentence, key)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is never followed: the key would travel to another address."""

    def redirect_request(self, req: urllib.request.Request, fp: Any, code: int, msg: str,
                         headers: Any, newurl: str) -> urllib.request.Request | None:
        target = urllib.parse.urlsplit(newurl)
        message = (f"Jochwacht answered with a redirect (HTTP {code}) to "
                   f"{target.scheme}://{target.hostname or '?'}; it is not followed.")
        raise ApiError(message)


class _ConnectionLostError(OSError):
    """The connection was there and was closed before an answer came."""


class _Connection(http.client.HTTPSConnection):
    """Reads the answer also when the sending was cut off.

    The service refuses a large SBOM (503, 429) before it has read it and closes
    the connection. ``http.client`` then fails in the middle of the sending and
    never looks at the answer that is already there."""

    def request(self, *args: Any, **kwargs: Any) -> None:
        if self.sock is None:
            self.connect()  # what fails here is no lost connection: name, network, certificate
        # Cut off while sending: the answer may be there, getresponse looks for it.
        with contextlib.suppress(ConnectionError, ssl.SSLError):
            super().request(*args, **kwargs)

    def getresponse(self) -> http.client.HTTPResponse:
        try:
            return super().getresponse()
        except (ConnectionError, ssl.SSLError) as exc:
            raise _ConnectionLostError(str(exc)) from None


class _HttpsHandler(urllib.request.HTTPSHandler):
    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        return self.do_open(_Connection, req, context=self._context)  # type: ignore[attr-defined]


def _body_of(exc: urllib.error.HTTPError) -> bytes:
    """The body of a refusal; what a closed connection took away is empty."""
    try:
        return exc.read()
    except (OSError, http.client.HTTPException):
        return b""


def build_opener() -> urllib.request.OpenerDirector:
    """An opener that verifies the certificate (honours SSL_CERT_FILE) and
    never follows a redirect."""
    context = ssl.create_default_context()
    return urllib.request.build_opener(NoRedirect(), _HttpsHandler(context=context))


def _redact(text: str, key: str) -> str:
    return text.replace(key, "***") if key else text


def _unreachable(base: str, exc: BaseException, key: str) -> ApiError:
    """A sentence that names the address and the variable, never a raw trace."""
    reason = getattr(exc, "reason", exc)
    host = urllib.parse.urlsplit(base).hostname or base
    if isinstance(reason, socket.gaierror):
        msg = (f"{host} is not reachable (the name does not resolve). Set the address of "
               f"your Jochwacht service in {URL_ENV}. Nothing was sent.")
    else:
        msg = (f"Could not reach {base}: {_redact(_clean(reason), key)}. The address comes "
               f"from {URL_ENV}. Nothing was sent.")
    return ApiError(msg)


class _TryAgainError(ApiError):
    """The service refused the SBOM with 503 or 429, or closed the connection
    before it answered: the same request is sent again after ``delay`` seconds."""

    def __init__(self, message: str, *, answer: str, delay: float) -> None:
        super().__init__(message)
        self.answer = answer
        self.delay = delay


def _with_jitter(delay: float) -> float:
    """*delay* and up to a quarter more (at least a second), never less: builds
    refused at the same moment do not all come back at the same moment."""
    return delay + random.uniform(0.0, max(1.0, delay / 4))  # noqa: S311 — a wait, no secret


@dataclass(frozen=True)
class StatusResult:
    exit_code: int
    line: str


def built_now() -> str:
    """X-Built-At: now, RFC 3339 in UTC with ``Z``."""
    return dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class Client:
    """One base address and one key; the opener can be replaced in tests.
    *progress* gets one line each time the SBOM is sent again."""

    def __init__(self, base: str, key: str, *, opener: Any = None,
                 progress: Callable[[str], None] | None = None) -> None:
        self.base = base
        self._progress = progress
        self._key = key
        self._opener = opener if opener is not None else build_opener()

    def _request(self, path: str, *, data: bytes | None = None,
                 extra: Mapping[str, str | bytes] | None = None,
                 accept: str = "application/json") -> urllib.request.Request:
        headers: dict[str, Any] = {"X-Api-Key": self._key, "Accept": accept,
                                   "User-Agent": f"jochwacht-sbom/{__version__}"}
        headers.update(extra or {})
        if data is not None:
            headers["Content-Type"] = "application/octet-stream"
        return urllib.request.Request(  # noqa: S310 — https checked in api_base
            self.base + path, data=data, headers=headers,
            method="POST" if data is not None else "GET")

    def upload(  # noqa: PLR0913 — what is sent, and the clock for the tests
        self, sbom: bytes, *, product: str, version: UploadVersion,
        retry_for: float = UPLOAD_RETRY_SECONDS,
        sleep: Callable[[float], None] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> dict[str, Any]:
        """POST the SBOM bytes as written to /v1/sbom-uploads; the UploadResult.

        503 and 429 mean "later": the same request is sent again after
        Retry-After (else ``_RETRY_DEFAULT``) and a little chance, as long as
        the next try starts within *retry_for* seconds of the first. A
        connection closed before the answer counts as 503. Every other refusal
        and a service that cannot be reached end at once. Sending again does
        not count twice: the service takes the same content as unchanged."""
        name = check_product(product)
        if not name:
            raise ApiError(f"The product is not named: --product or {PRODUCT_ENV}. "
                           "Nothing was sent.")
        label = check_release(version.label)
        kind = check_kind(version.kind)
        if not kind:
            raise ApiError("The version kind is not named: name the version with --release "
                           "or --branch. Nothing was sent.")
        if len(sbom) > MAX_SBOM_BYTES:
            raise ApiError(f"The SBOM is {len(sbom)} bytes; the service takes at most 20 MB. "
                           "Nothing was sent.")
        # UTF-8 bytes: http.client would encode a str as latin-1 and fail on any
        # other character; the service reads the bytes back as UTF-8.
        extra: dict[str, str | bytes] = {"X-Product": name.encode("utf-8"),
                                         "X-Version-Kind": kind}
        if label:
            extra["X-Version"] = label.encode("utf-8")
        commit = check_commit(version.commit)
        if commit:
            extra["X-Commit"] = commit
        if version.built_at:
            extra["X-Built-At"] = version.built_at
        sleep = sleep or time.sleep
        clock = clock or time.monotonic
        start = clock()
        tries = 1
        while True:
            try:
                return self._send_once(self._request(UPLOAD_PATH, data=sbom, extra=extra))
            except _TryAgainError as exc:
                now = clock()
                left = start + retry_for - now
                if exc.delay > left:
                    tried = f" Sent {tries} times in {int(now - start)} s." if tries > 1 else ""
                    raise ApiError(f"{exc}{tried}") from None
                delay = min(_with_jitter(exc.delay), left)
                if self._progress is not None:
                    self._progress(f"Jochwacht answered {exc.answer}; sending the SBOM again "
                                   f"in {round(delay)} s")
            sleep(delay)
            tries += 1

    def _send_once(self, req: urllib.request.Request) -> dict[str, Any]:
        """One try of the upload; ``_TryAgainError`` for 503, 429 and a lost connection."""
        try:
            with self._opener.open(req, timeout=_TIMEOUT_SECONDS) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            code, sentence = _refusal_text(_body_of(exc), self._key, _UPLOAD_SENTENCES)
            if exc.code == 404 and not code:
                sentence = (f"{self.base} has no {UPLOAD_PATH}: is {URL_ENV} the address "
                            f"of your Jochwacht service?")
            msg = f"Jochwacht refused the SBOM (HTTP {exc.code} {code}): {sentence}".replace(
                "  ", " ")
            if exc.code in _RETRY_DEFAULT:
                after = _retry_after(exc.headers)
                delay = after if after is not None else _RETRY_DEFAULT[exc.code]
                raise _TryAgainError(msg, answer=f"{exc.code} {code}".strip(),
                                     delay=max(1.0, delay)) from None
            raise ApiError(msg) from None
        except _ConnectionLostError:
            # Whether it arrived is unknown; the same content does not count twice.
            msg = f"{self.base} closed the connection before it answered."
            raise _TryAgainError(msg, answer="nothing and closed the connection",
                                 delay=_RETRY_DEFAULT[503]) from None
        except (urllib.error.URLError, ssl.SSLError, OSError) as exc:
            raise _unreachable(self.base, exc, self._key) from None
        except (ValueError, http.client.HTTPException) as exc:
            msg = f"The request to {self.base} failed ({type(exc).__name__})."
            raise ApiError(msg) from None
        try:
            answer = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            answer = None
        if not isinstance(answer, dict) or "sbom_upload_public_id" not in answer:
            msg = f"Jochwacht answered something that is no upload answer from {self.base}."
            raise ApiError(msg)
        return answer

    def upload_state(self, path: str) -> tuple[int, dict[str, Any], float | None]:
        """One call of the upload's status (#407): ``(HTTP status, body or
        problem, Retry-After seconds)``."""
        req = self._request(path)
        try:
            with self._opener.open(req, timeout=60) as resp:
                status, raw, headers = resp.status, resp.read(), resp.headers
        except urllib.error.HTTPError as exc:
            status, raw, headers = exc.code, exc.read(), exc.headers
        except (urllib.error.URLError, ssl.SSLError, OSError) as exc:
            raise _unreachable(self.base, exc, self._key) from None
        except (ValueError, http.client.HTTPException) as exc:
            msg = f"The request to {self.base} failed ({type(exc).__name__})."
            raise ApiError(msg) from None
        return status, _problem(raw), _retry_after(headers)

    def status_once(self, path: str) -> tuple[int, str, dict[str, Any], float | None]:
        """One light call: ``(HTTP status, text line, problem, Retry-After seconds)``.
        Asked with ``Accept: text/plain``: the light (200, and 422 release_blocked)
        comes as one ready sentence; every other answer stays a problem."""
        req = self._request(path, accept="text/plain")
        try:
            with self._opener.open(req, timeout=60) as resp:
                status, raw, headers = resp.status, resp.read(), resp.headers
        except urllib.error.HTTPError as exc:
            status, raw, headers = exc.code, exc.read(), exc.headers
        except (urllib.error.URLError, ssl.SSLError, OSError) as exc:
            raise _unreachable(self.base, exc, self._key) from None
        except (ValueError, http.client.HTTPException) as exc:
            msg = f"The request to {self.base} failed ({type(exc).__name__})."
            raise ApiError(msg) from None
        kind = (headers.get("Content-Type") or "") if headers is not None else ""
        problem = _problem(raw) if "json" in kind else {}
        line = "" if problem else _clean(raw.decode("utf-8", errors="replace").strip())[:500]
        return status, _redact(line, self._key), problem, _retry_after(headers)

    def line_of(self, status: int, line: str, problem: dict[str, Any]) -> str:
        """The ready sentence; without one the code and a sentence for it."""
        if line:
            return line
        raw = json.dumps(problem).encode("utf-8")
        code, sentence = _refusal_text(raw, self._key, _STATUS_SENTENCES)
        return f"Jochwacht answered HTTP {status} {code}: {sentence}".strip()


#: Our sentence per code of the light (errors.yaml).
_STATUS_SENTENCES = {
    "not_found": ("Nothing to show for this key: the upload or product is unknown or "
                  "belongs to another company, or the key is not the one that sent it."),
    "upload_superseded": ("A later upload of this version replaced this one; the light of "
                          "this build is undetermined. Run the pipeline again, or ask the "
                          "light of the version (--product prd_… --release …)."),
    "sbom_correction_pending": ("This upload waits for a person to confirm it in the "
                                "portal."),
    "upload_ingesting": "The upload is still read in; ask again later (--wait).",
    "light_pending": ("The version is still compared with the sources; ask again later "
                      "(--wait)."),
    "api_key_invalid": f"The API key is unknown or revoked; check {KEY_ENV}.",
    "api_key_missing": f"No API key was sent. Set {KEY_ENV}.",
    "scope_missing": "This API key may not read the light (scope ci_status).",
    "rate_limited": "Too many calls with this key; ask again later.",
}


def _own_path(href: str, base: str, pattern: re.Pattern[str]) -> str | None:
    """The path of *href* when it is one of this API: a bare path, or (#407:
    the contract writes ``https://…/v1/sbom-uploads/…``) an address on the
    very host the key goes to. Never another host, never a query."""
    parts = urllib.parse.urlsplit(href)
    if parts.query or parts.fragment or not pattern.fullmatch(parts.path):
        return None
    if parts.scheme or parts.netloc:
        own = urllib.parse.urlsplit(base) if base else None
        if (own is None or parts.scheme != "https" or parts.netloc != own.netloc
                or parts.username or parts.password):
            return None
        if not parts.path.startswith(own.path.rstrip("/") + "/") and own.path not in ("", "/"):
            return None
    return parts.path


def status_path(href: str | None, *, product: str = "", label: str = "",
                purpose: str = "build", base: str = "") -> str:
    """The path to ask: the saved ``light_href`` (a path of this API, or an
    address on its own host, never another host), else the light of the
    version by product id and label."""
    if purpose not in PURPOSES:
        msg = f"--purpose must be build or release (got {_clean(purpose)[:20]!r})."
        raise ApiError(msg)
    if href:
        own = _own_path(href, base, _LIGHT_HREF)
        if own is None:
            msg = f"The light address {_clean(href)[:120]!r} is no light of a Jochwacht upload."
            raise ApiError(msg)
        path = own
    else:
        prd = product.strip()
        if not _PRODUCT_ID.fullmatch(prd):
            msg = ("Without a saved upload, status needs the product's id (prd_… as in the "
                   "portal; a name is not enough here) and --release.")
            raise ApiError(msg)
        name = check_release(label)
        if not name:
            msg = "Without a saved upload, status needs --release: the label of the version."
            raise ApiError(msg)
        path = VERSION_LIGHT_PATH.format(product=prd,
                                         label=urllib.parse.quote(name, safe=""))
    return f"{path}?purpose={purpose}"


#: Seconds between two progress lines of ``status --wait``.
PROGRESS_EVERY = 60.0


def wait_for_status(
    client: Client,
    *,
    path: str,
    wait: float,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    progress: Callable[[str], None] | None = None,
    components: int = 0,
) -> StatusResult:
    """Ask until there is a light or *wait* seconds are over. 200 → 0 (the
    light, whatever its colour: with purpose=build it never refuses), 422
    release_blocked → 1, 503 and 429 asked again after Retry-After while time
    is left, then 2; every other answer → 2 at once.

    While it waits, *progress* gets a line at the first wait and then at most
    once a minute ("waiting: light_pending (1300 components), 2 of 15 min"):
    a wait of minutes without a word looks like a hang."""
    start = clock()
    deadline = start + max(0.0, wait)
    said: float | None = None
    while True:
        status, line, problem, after = client.status_once(path)
        text = client.line_of(status, line, problem)
        if status == 200:
            return StatusResult(0, text)
        code = problem.get("code")
        if status == 422 and (code == "release_blocked" or (not problem and line)):
            return StatusResult(1, text)
        if code == INGEST_FAILED:          # 409, failure_reason in the problem
            return StatusResult(EXIT_INGEST_FAILED, ingest_failed_line(problem))
        if status in _RETRY_DEFAULT:
            delay = after if after is not None else _RETRY_DEFAULT[status]
            if clock() + delay > deadline:
                if code == UPLOAD_INGESTING:
                    return StatusResult(2, not_yet_ingested(wait))
                return StatusResult(2, text)
            now = clock()
            if progress is not None and (said is None or now - said >= PROGRESS_EVERY):
                said = now
                what = str(code or status)
                if components:
                    what += f" ({components} components)"
                progress(f"waiting: {what}, {int((now - start) // 60)} of "
                         f"{max(1, round(wait / 60))} min")
            sleep(delay)
            continue
        return StatusResult(2, text)


_NOT_YET_INGESTED = ("Not yet ingested: Jochwacht accepted the SBOM but has not read it in "
                     "after {wait} s; the SBOM in force stays monitored. Ask again: "
                     "jochwacht-sbom status --wait 600")


def not_yet_ingested(wait: float) -> str:
    return _NOT_YET_INGESTED.format(wait=int(wait))


def confirmation_line(body: Mapping[str, Any]) -> str:
    """confirmation_pending (#407; up to 0.22 the 409 of the send): a tag in
    the field gets another content and waits for a person in the portal."""
    line = _UPLOAD_SENTENCES["sbom_correction_pending"]
    where = body.get("portal_url")
    if isinstance(where, str) and where.startswith("https://"):
        line += f" {_clean(where)[:300]}"
    return line


def ingest_failed_line(body: Mapping[str, Any]) -> str:
    """The line of an upload the service accepted but could not read in: the
    code of ``failure_reason`` as the service names it and the sentence of
    its ``detail``. Never a branch per code (contract #407: the list is the
    service's)."""
    reason = _clean(str(body.get("failure_reason") or ""))[:64] or "no reason given"
    detail = _clean(body.get("detail") or "")[:300]
    line = (f"Ingest failed ({reason}): Jochwacht accepted the SBOM but could not read it "
            f"in; the SBOM in force stays monitored.")
    return f"{line} {detail}" if detail else line


def upload_status_path(upload_id: object, *, href: object = None, base: str = "") -> str:
    """The status of one upload (#407): ``status_href`` when it is an address
    of this API, else ``/v1/sbom-uploads/upl_…`` from the id."""
    if isinstance(href, str) and href:
        own = _own_path(href, base, _STATUS_HREF)
        if own is None:
            msg = f"The status address {_clean(href)[:120]!r} is no status of a Jochwacht upload."
            raise ApiError(msg)
        return own
    text = str(upload_id or "")
    if not _UPLOAD_ID.fullmatch(text):
        msg = f"The upload id {_clean(text)[:40]!r} is no id of a Jochwacht upload."
        raise ApiError(msg)
    return f"{UPLOAD_PATH}/{text}"


def status_of_light(light: str) -> str:
    """The status path of the upload a light path belongs to (``…/light``)."""
    return light.split("?", 1)[0].removesuffix("/light")


def wait_for_ingest(
    client: Client,
    answer: dict[str, Any],
    *,
    wait: float,
    sleep: Callable[[float], None] | None = None,
    clock: Callable[[], float] | None = None,
    progress: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """The upload answer with the result of its status (#407).

    An answer without ``state`` is the contract before #407 and returned as
    it is. Otherwise the status (``status_href``) is asked at once — the
    result is never in the first answer, even when it says ``ingested`` —
    and, while it says ``ingesting``, again after Retry-After (else 5 s)
    until it is read in, failed, or *wait* seconds are over; then the answer
    still says ``ingesting``. The status's fields (added, removed, unchanged,
    replaced, confirmation_pending, failure_reason) are laid over the first
    answer."""
    if "state" not in answer:
        return answer
    path = upload_status_path(answer.get("sbom_upload_public_id"),
                              href=answer.get("status_href"), base=client.base)
    sleep = sleep or time.sleep
    clock = clock or time.monotonic
    start = clock()
    deadline = start + max(0.0, wait)
    delay = 0.0
    said: float | None = None
    while True:
        if delay:
            if clock() + delay > deadline:
                return answer
            now = clock()
            if progress is not None and (said is None or now - said >= PROGRESS_EVERY):
                said = now
                progress(f"waiting: {INGESTING}, {int((now - start) // 60)} of "
                         f"{max(1, round(wait / 60))} min")
            sleep(delay)
        status, body, after = client.upload_state(path)
        if status == 200:
            if body.get("state") not in (INGESTING, INGESTED, INGEST_FAILED):
                msg = (f"Jochwacht answered something that is no upload status from "
                       f"{client.base}.")
                raise ApiError(msg)
            answer = {**answer, **body}
            if answer.get("state") != INGESTING:
                return answer
            delay = after if after is not None else 5.0
            continue
        if status in _RETRY_DEFAULT:
            delay = after if after is not None else _RETRY_DEFAULT[status]
            continue
        raise ApiError(client.line_of(status, "", body))


def save_last_upload(project_dir: Path, base: str, answer: dict[str, Any],
                     components: int = 0) -> Path:
    """Keep the upload answer for a later ``jochwacht-sbom status`` — never the key.
    *components*: how many the SBOM sent held, for the progress of ``status``."""
    from jochwacht_sbom.safe_write import ensure_folder, write_file

    where = project_dir / LAST_UPLOAD
    ensure_folder(where.parent)  # never through a symbolic link (sicherheit-2, S2)
    kept: dict[str, Any] = {"api_url": base, "answer": answer}
    if components:
        kept["components"] = components
    write_file(where, (json.dumps(kept, indent=2)
                       + "\n").encode("utf-8"))
    return where


def load_last_upload(project_dir: Path) -> dict[str, Any]:
    where = project_dir / LAST_UPLOAD
    try:
        data = json.loads(where.read_text(encoding="utf-8"))
    except FileNotFoundError:
        msg = (f"No {LAST_UPLOAD} in {project_dir}: run `jochwacht-sbom . --send` in this "
               f"directory first, or give --status-href.")
        raise ApiError(msg) from None
    except (OSError, json.JSONDecodeError) as exc:
        msg = f"{where} is not readable: {exc}"
        raise ApiError(msg) from None
    if not isinstance(data, dict):
        msg = f"{where} is not an upload answer."
        raise ApiError(msg)
    return data
