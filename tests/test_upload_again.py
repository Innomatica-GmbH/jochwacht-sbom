"""``--send`` sends the SBOM again when the service says "later" (503, 429).

Until 0.26.1 the upload was sent once: a 503 with Retry-After made the
customer's build red at once. The clock and the waits are replaced here, so no
test waits.
"""

from __future__ import annotations

import urllib.error
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner
from test_send_status import (
    BASE,
    ENV,
    HREF,
    KEY,
    UPLOAD_CODES,
    Answer,
    FakeOpener,
    V,
    _project,
    problem,
    result,
)

from jochwacht_sbom import api
from jochwacht_sbom.api import ApiError, Client

BUSY = problem(503, "unavailable")
LIMITED = problem(429, "rate_limited")
OK: Answer = (201, result(), {})


class Clock:
    """A clock that only moves by the waits."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.slept: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


def _upload(opener: Any, **more: Any) -> tuple[dict[str, Any], Clock, list[str]]:
    clock, lines = Clock(), []
    client = Client(BASE, KEY, opener=opener, progress=lines.append)
    answer = client.upload(b'{"a":1}', product="fw", version=V, sleep=clock.sleep,
                           clock=clock, **more)
    return answer, clock, lines


def _fails(opener: Any) -> tuple[str, Clock, list[str]]:
    clock, lines = Clock(), []
    client = Client(BASE, KEY, opener=opener, progress=lines.append)
    with pytest.raises(ApiError) as caught:
        client.upload(b"{}", product="fw", version=V, sleep=clock.sleep, clock=clock)
    return str(caught.value), clock, lines


@pytest.mark.parametrize(("status", "body", "after", "least"), [
    (503, BUSY, {"Retry-After": "5"}, 5.0),
    (429, LIMITED, {"Retry-After": "12"}, 12.0),
    (503, BUSY, {}, 30.0),
    (429, LIMITED, {}, 60.0),
    (503, BUSY, {"Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT"}, 30.0),
    (503, "<html>Service Unavailable</html>", {}, 30.0),  # a proxy before the service
])
def test_once_refused_then_accepted(status: int, body: Any, after: dict[str, str],
                                    least: float) -> None:
    opener = FakeOpener([(status, body, after), OK])
    answer, clock, lines = _upload(opener)
    assert answer["light_href"] == HREF
    [waited] = clock.slept
    assert least <= waited <= least + max(1.0, least / 4)  # never before Retry-After
    [line] = lines
    assert str(status) in line and f"in {round(waited)} s" in line and KEY not in line


def test_the_same_request_is_sent_again() -> None:
    opener = FakeOpener([(503, BUSY, {"Retry-After": "5"}), OK])
    _upload(opener)
    first, second = opener.requests
    assert first.data == second.data == b'{"a":1}'
    assert first.header_items() == second.header_items()
    assert first.full_url == second.full_url


@pytest.mark.parametrize(("status", "body"), [(503, BUSY), (429, LIMITED)])
def test_always_refused_ends_within_the_limit(status: int, body: dict[str, Any]) -> None:
    opener = FakeOpener([(status, body, {"Retry-After": "30"})] * 50)
    text, clock, lines = _fails(opener)
    passed = clock.now - 1000.0  # not sum(slept): that rounds differently
    assert 200 < passed <= api.UPLOAD_RETRY_SECONDS
    assert len(lines) == len(clock.slept) == len(opener.requests) - 1
    assert f"HTTP {status} {body['code']}" in text
    assert f"Sent {len(opener.requests)} times in {int(passed)} s." in text


def test_retry_after_0_does_not_hammer(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(api.random, "uniform", lambda low, high: low)
    opener = FakeOpener([(503, BUSY, {"Retry-After": "0"})] * 1000)
    _, clock, _ = _fails(opener)
    assert min(clock.slept) >= 1.0


def test_a_wait_longer_than_the_limit_ends_at_once() -> None:
    opener = FakeOpener([(429, LIMITED, {"Retry-After": "3600"})])
    text, clock, lines = _fails(opener)
    assert clock.slept == [] and lines == [] and len(opener.requests) == 1
    assert "HTTP 429" in text and "times" not in text


def test_the_time_of_a_slow_try_counts() -> None:
    clock = Clock()

    class Slow(FakeOpener):
        def open(self, req: Any, timeout: float = 0) -> Any:
            clock.now += 280
            return super().open(req, timeout)

    opener = Slow([(503, BUSY, {"Retry-After": "30"}), OK])
    with pytest.raises(ApiError, match="503"):
        Client(BASE, KEY, opener=opener).upload(b"{}", product="fw", version=V,
                                                sleep=clock.sleep, clock=clock)
    assert len(opener.requests) == 1 and clock.slept == []


@pytest.mark.parametrize(("status", "code"),
                         [(s, c) for s, c in UPLOAD_CODES if s not in (429, 503)])
def test_every_other_refusal_is_sent_once(status: int, code: str) -> None:
    opener = FakeOpener([(status, problem(status, code), {"Retry-After": "5"})])
    text, clock, lines = _fails(opener)
    assert len(opener.requests) == 1 and clock.slept == [] and lines == []
    assert f"HTTP {status} {code}" in text


def test_a_refusal_after_a_503_ends_it() -> None:
    opener = FakeOpener([(503, BUSY, {"Retry-After": "5"}),
                         (401, problem(401, "api_key_invalid"), {})])
    text, clock, _ = _fails(opener)
    assert "HTTP 401" in text and len(clock.slept) == 1


def test_a_service_that_cannot_be_reached_is_asked_once() -> None:
    class Broken:
        calls = 0

        def open(self, req: Any, timeout: float = 0) -> Any:
            self.calls += 1
            raise urllib.error.URLError("no route to host")

    opener = Broken()
    text, clock, _ = _fails(opener)
    assert opener.calls == 1 and clock.slept == [] and "Could not reach" in text


def test_send_says_one_line_and_stays_green(tmp_path: Path,
                                            monkeypatch: pytest.MonkeyPatch) -> None:
    """The whole way of a pipeline: 503, one line in the log, exit 0."""
    from jochwacht_sbom import cli

    opener = FakeOpener([(503, BUSY, {"Retry-After": "5"}), OK])
    slept: list[float] = []
    monkeypatch.setattr(api, "build_opener", lambda: opener)
    monkeypatch.setattr(api.time, "sleep", slept.append)
    res = CliRunner().invoke(cli.main, [str(_project(tmp_path)), "--send", "--yes"], env=ENV)
    assert res.exit_code == 0, res.output
    assert len(slept) == 1 and len(opener.requests) == 2
    assert res.output.count("sending the SBOM again") == 1
    assert KEY not in res.output
