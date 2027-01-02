"""A large SBOM is refused before it is read, and the connection is closed.

The service answers 503 or 429 to a large body without reading it. The sender
is still writing then and gets "Broken pipe"; the answer must be read all the
same, or a busy service makes the build red after all. Over real TLS: a
replaced opener cannot show it.
"""

from __future__ import annotations

import json
import shutil
import socket
import ssl
import struct
import subprocess
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest
from test_send_status import HREF, KEY, V, problem, result

from jochwacht_sbom import api
from jochwacht_sbom.api import ApiError, Client

MB = 1024 * 1024


class Server:
    """Plays one *way* per connection: ``early`` answers and closes without
    reading the body, ``silent`` closes without an answer, ``take`` reads it."""

    def __init__(self, cert: Path, key: Path) -> None:
        self.ways: list[str] = []
        self.taken: list[int] = []
        self._tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._tls.load_cert_chain(str(cert), str(key))
        self._socket = socket.create_server(("127.0.0.1", 0))
        self.base = f"https://127.0.0.1:{self._socket.getsockname()[1]}"
        threading.Thread(target=self._serve, daemon=True).start()

    def close(self) -> None:
        self._socket.close()

    def _serve(self) -> None:
        while True:
            try:
                plain, _ = self._socket.accept()
            except OSError:
                return
            with self._tls.wrap_socket(plain, server_side=True) as conn:
                self._answer(conn, self.ways.pop(0))

    def _answer(self, conn: ssl.SSLSocket, way: str) -> None:
        head = b""
        while b"\r\n\r\n" not in head:
            head += conn.recv(4096)
        head, _, body = head.partition(b"\r\n\r\n")
        if way == "silent":  # a reset, as a server that closes with unread data gives it
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            return
        if way == "early":
            self._send(conn, "503 Busy", problem(503, "unavailable"), "Retry-After: 5\r\n")
            return
        length = int(next(ln for ln in head.lower().split(b"\r\n")
                          if ln.startswith(b"content-length:")).split(b":")[1])
        got = len(body)
        while got < length:
            got += len(conn.recv(65536))
        self.taken.append(got)
        self._send(conn, "201 Created", result())

    @staticmethod
    def _send(conn: ssl.SSLSocket, status: str, body: object, more: str = "") -> None:
        raw = json.dumps(body).encode()
        conn.sendall(f"HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{more}"
                     f"Content-Length: {len(raw)}\r\nConnection: close\r\n\r\n".encode() + raw)


@pytest.fixture
def server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Server]:
    if not shutil.which("openssl"):
        pytest.skip("openssl not installed: no certificate for the local https server")
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
    monkeypatch.setenv("SSL_CERT_FILE", str(cert))
    made = Server(cert, key)
    yield made
    made.close()


@pytest.mark.parametrize("size", [1000, MB, 8 * MB])
@pytest.mark.parametrize("way", ["early", "silent"])
def test_a_cut_off_sending_is_tried_again(server: Server, way: str, size: int) -> None:
    server.ways = [way, "take"]
    slept: list[float] = []
    lines: list[str] = []
    client = Client(server.base, KEY, progress=lines.append)
    answer = client.upload(b"x" * size, product="fw", version=V, sleep=slept.append)
    assert answer["light_href"] == HREF and server.taken == [size]
    [waited], [line] = slept, lines
    assert waited >= 5 and ("503" in line or "closed the connection" in line)
    assert KEY not in line


def test_always_cut_off_ends_within_the_limit(server: Server) -> None:
    server.ways = ["silent"] * 50
    now = [0.0]

    def sleep(seconds: float) -> None:
        now[0] += seconds

    with pytest.raises(ApiError, match="closed the connection before it answered") as caught:
        Client(server.base, KEY).upload(b"x" * (8 * MB), product="fw", version=V,
                                        sleep=sleep, clock=lambda: now[0])
    assert 200 < now[0] <= api.UPLOAD_RETRY_SECONDS
    assert "times in" in str(caught.value) and KEY not in str(caught.value)


def test_no_connection_at_all_is_not_tried_again() -> None:
    with socket.create_server(("127.0.0.1", 0)) as free:
        port = free.getsockname()[1]
    slept: list[float] = []
    with pytest.raises(ApiError, match="Could not reach"):
        Client(f"https://127.0.0.1:{port}", KEY).upload(b"{}", product="fw", version=V,
                                                         sleep=slept.append)
    assert slept == []
