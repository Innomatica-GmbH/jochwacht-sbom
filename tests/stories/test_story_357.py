"""story(357): the tool sends the bill to the upload path the service has.

The tool's half, through the command line with uptime-kuma at 4226a7c (the
ticket's bill: ~1187 components, ~510 KB): ``--send`` posts the bill to
``POST /v1/sbom-uploads`` of contract v1 and asks the state at
``/v1/sbom-uploads/upl_…``, never at ``/api/v1/subscriptions/…``. Only the
network boundary (``api.build_opener``) is replaced, by a server that answers
as the contract says. The service's half (413/404/410, the sandbox run) is
the service's story.
"""

from __future__ import annotations

import io
import json
import shutil
import urllib.error
import urllib.request
from email.message import Message
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner
from storykit import FIX

from jochwacht_sbom import api
from jochwacht_sbom.cli import main

pytestmark = pytest.mark.story(357)

BASE = "https://jochwacht.example.test"
UPL = "upl_5d0e2b9c71a4f836"
PRD = "prd_0123456789abcdef"
KEY = "jw_test_" + "k" * 24


class _Answer(io.BytesIO):
    def __init__(self, status: int, body: dict[str, Any]) -> None:
        super().__init__(json.dumps(body).encode())
        self.status = status
        self.headers = Message()
        self.headers["Content-Type"] = "application/json"

    def __enter__(self) -> _Answer:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


class ContractServer:
    """Answers by method and path as contract v1 does; anything else is 404."""

    def __init__(self) -> None:
        self.requests: list[urllib.request.Request] = []

    def open(self, req: urllib.request.Request, timeout: float = 0) -> _Answer:
        self.requests.append(req)
        method, url = req.get_method(), req.full_url
        common = {"sbom_upload_public_id": UPL, "product_public_id": PRD,
                  "label": "test-1.0", "kind": "tag",
                  "status_href": f"{BASE}/v1/sbom-uploads/{UPL}",
                  "light_href": f"{BASE}/v1/sbom-uploads/{UPL}/light"}
        if method == "POST" and url == f"{BASE}/v1/sbom-uploads":
            return _Answer(201, {**common, "state": "ingesting"})
        if method == "GET" and url == f"{BASE}/v1/sbom-uploads/{UPL}":
            return _Answer(200, {**common, "state": "ingested", "failure_reason": None,
                                 "portal_url": f"{BASE}/portal/x", "unchanged": False,
                                 "replaced": False, "added": 1181, "removed": 0,
                                 "confirmation_pending": False, "check_deferred": False})
        raise urllib.error.HTTPError(url, 404, "not found", Message(), io.BytesIO(b""))


def test_send_posts_the_bill_to_v1_sbom_uploads(tmp_path: Path,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    proj = tmp_path / "uptime-kuma"
    shutil.copytree(FIX / "uptime_kuma_4226a7c", proj,
                    ignore=shutil.ignore_patterns("SOURCE.md"))
    server = ContractServer()
    monkeypatch.setattr(api, "build_opener", lambda: server)
    res = CliRunner().invoke(main, [str(proj), "--send", "--yes"],
                             env={"JOCHWACHT_API_KEY": KEY, "JOCHWACHT_API_URL": BASE})
    assert res.exit_code == 0, res.output
    post, status = server.requests[0], server.requests[1]
    assert (post.get_method(), post.full_url) == ("POST", f"{BASE}/v1/sbom-uploads")
    assert (status.get_method(), status.full_url) == ("GET", f"{BASE}/v1/sbom-uploads/{UPL}")
    assert not any("subscriptions" in r.full_url for r in server.requests)
    sent = post.data
    assert isinstance(sent, bytes) and len(sent) > 500_000
    assert sent == (proj / ".jochwacht" / "sent.cdx.json").read_bytes()
    assert len(json.loads(sent)["components"]) == 1181
    assert "1181 added, 0 removed" in " ".join(res.output.split())
