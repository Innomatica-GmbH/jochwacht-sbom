"""story(2387): a busy service does not make my build red.

Real path: ``--send --yes`` as in a pipeline, over https to a server on this
machine that answers 503 with Retry-After once and then takes the SBOM. Until
0.26.1 the first 503 ended the run with exit 1.
"""

from __future__ import annotations

import json
import shutil
import ssl
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from click.testing import CliRunner

from jochwacht_sbom.cli import main

pytestmark = pytest.mark.story(2387)

KEY = "jw_test_" + "k" * 24
UPL = "upl_5d0e2b9c71a4f836"


@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl for a certificate")
def test_a_503_is_waited_for_and_the_same_sbom_is_sent_again(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
         "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
    seen: list[tuple[float, bytes]] = []

    class Busy(BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None:
            """Nothing on the test's output."""

        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers["Content-Length"]))
            seen.append((time.monotonic(), body))
            if len(seen) == 1:
                status, kind = 503, "application/problem+json"
                answer = {"type": "about:blank", "status": 503, "code": "unavailable",
                          "title": "The service is temporarily unavailable."}
            else:
                status, kind = 201, "application/json"
                answer = {"sbom_upload_public_id": UPL, "label": "1.4.2", "kind": "tag",
                          "unchanged": False, "added": 1, "removed": 0,
                          "light_href": f"/v1/sbom-uploads/{UPL}/light"}
            raw = json.dumps(answer).encode()
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(raw)))
            if status == 503:
                self.send_header("Retry-After", "2")
            self.end_headers()
            self.wfile.write(raw)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Busy)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("SSL_CERT_FILE", str(cert))

    proj = tmp_path / "app"
    proj.mkdir()
    (proj / "requirements.txt").write_text("flask==3.0.0\n", encoding="utf-8")
    try:
        res = CliRunner().invoke(main, [str(proj), "--send", "--yes"], env={
            "JOCHWACHT_API_KEY": KEY, "JOCHWACHT_PRODUCT": "fw", "JOCHWACHT_RELEASE": "1.4.2",
            "JOCHWACHT_API_URL": f"https://127.0.0.1:{server.server_address[1]}"})
    finally:
        server.shutdown()
        server.server_close()

    assert res.exit_code == 0, res.output
    (first, sent), (second, again) = seen
    assert sent == again == (proj / ".jochwacht" / "sent.cdx.json").read_bytes()
    assert second - first >= 2
    assert res.output.count("Jochwacht answered 503 unavailable; sending the SBOM again") == 1
    assert KEY not in res.output
