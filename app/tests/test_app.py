import os
import signal
import socket
import subprocess
import sys
import time

import httpx
import pytest


@pytest.fixture
def server():
    """A real uvicorn process, since signal handling needs a main thread."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "shch_app.main:app", "--port", str(port)],
        env={**os.environ, "APP_VERSION": "1.2.3", "APP_COMMIT": "abc123"},
    )
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                httpx.get(f"{base}/version")
                break
            except httpx.TransportError:
                time.sleep(0.1)
        else:
            pytest.fail("server did not start")
        yield proc, base
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def test_healthz(server):
    _, base = server
    r = httpx.get(f"{base}/healthz")
    assert r.status_code == 200
    body = r.json()
    assert set(body) == {"status", "version", "uptimeSec"}
    assert body["status"] == "ok"
    assert body["version"] == "1.2.3"
    assert isinstance(body["uptimeSec"], int)


def test_version(server):
    _, base = server
    r = httpx.get(f"{base}/version")
    assert r.status_code == 200
    assert r.json() == {"version": "1.2.3", "commit": "abc123"}


@pytest.mark.parametrize("path", ["/", "/healthz/", "/docs", "/redoc", "/openapi.json"])
def test_other_paths_are_404(server, path):
    _, base = server
    r = httpx.get(base + path)
    assert r.status_code == 404
    assert r.json() == {"detail": "Not Found"}


def test_sigusr1_degrades_without_exiting(server):
    proc, base = server
    proc.send_signal(signal.SIGUSR1)
    deadline = time.monotonic() + 5
    while (r := httpx.get(f"{base}/healthz")).status_code != 503:
        assert time.monotonic() < deadline, "health never degraded"
        time.sleep(0.05)
    assert r.json() == {"status": "degraded"}
    assert httpx.get(f"{base}/version").status_code == 200
    assert proc.poll() is None
