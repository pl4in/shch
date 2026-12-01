import importlib.util
import json
import os
import socketserver
import threading
import time
from http.server import BaseHTTPRequestHandler

import pytest
from conftest import ROOT


@pytest.fixture
def watch(tmp_path, monkeypatch):
    monkeypatch.setenv("SHCH_DOCKER_SOCKET", str(tmp_path / "docker.sock"))
    monkeypatch.setenv("SHCH_EVENTS_FILE", str(tmp_path / "events.jsonl"))
    monkeypatch.setenv("SHCH_RUN_DIR", str(tmp_path))
    spec = importlib.util.spec_from_file_location("shch_watch", ROOT / "host/shch_watch.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def lines(watch):
    def read():
        if not watch.OUTPUT.exists():
            return []
        return [json.loads(line) for line in watch.OUTPUT.read_text().splitlines()]

    return read


@pytest.fixture
def docker(watch):
    """A fake Docker API on the Unix socket. responses maps a path prefix to JSON."""
    responses, requests = {}, []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(self.path)
            for prefix, body in responses.items():
                if self.path.startswith(prefix):
                    data = body if isinstance(body, bytes) else json.dumps(body).encode()
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
            self.send_error(404)

        def address_string(self):
            return "unix"

        def log_message(self, *_):
            pass

    server = socketserver.ThreadingUnixStreamServer(watch.SOCKET, Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield responses, requests
    server.shutdown()
    server.server_close()


def event(action, name="shch-app", at=None, **attributes):
    return {
        "Action": action,
        "Actor": {"Attributes": {"name": name, **attributes}},
        "timeNano": at or time.time_ns() + 10**9,
    }


def app(running=True, health="healthy", nano=500_000_000):
    return {
        "Id": "abc",
        "State": {"Running": running, "Health": {"Status": health}},
        "HostConfig": {"NanoCpus": nano},
    }


def stats(second, cpu_ns):
    return {"read": f"2026-12-01T00:00:{second:02d}.123456789Z", "cpu_stats": {"cpu_usage": {"total_usage": cpu_ns}}}


def test_die(watch, lines):
    watch.handle_event(event("die", exitCode="137"))
    (line,) = lines()
    assert line["event"] == "die" and line["container"] == "shch-app" and line["exitCode"] == 137
    assert line["ts"].endswith("+00:00")


def test_die_during_maintenance_is_planned(watch, lines):
    watch.MAINTENANCE.touch()
    watch.handle_event(event("die", exitCode="143"))
    assert lines()[0]["event"] == "die_planned"


def test_stale_maintenance_marker_is_ignored(watch, lines):
    watch.MAINTENANCE.touch()
    old = time.time() - 301
    os.utime(watch.MAINTENANCE, (old, old))
    watch.handle_event(event("die", exitCode="1"))
    assert lines()[0]["event"] == "die"


def test_other_containers_are_ignored(watch, lines):
    watch.handle_event(event("die", name="helper", exitCode="1"))
    watch.handle_event(event("die", name="shch-app-quarantined-1", exitCode="1"))
    assert lines() == []


def test_restart_and_health(watch, lines):
    watch.handle_event(event("restart"))
    watch.handle_event(event("health_status: unhealthy"))
    watch.handle_event(event("health_status: healthy"))
    assert [(x["event"], x.get("status")) for x in lines()] == [
        ("restart", None), ("health_status", "unhealthy"), ("health_status", "healthy"),
    ]


def test_replayed_events_are_not_counted_twice(watch, lines, docker):
    responses, requests = docker
    first = event("die", exitCode="1")
    responses["/events"] = json.dumps(first).encode() + b"\n"
    stream = watch.EventStream()
    stream.read()
    stream.read()
    assert [x["event"] for x in lines()] == ["die"]
    seconds, nanos = divmod(first["timeNano"] + 1, 10**9)
    assert f"since={seconds}.{nanos:09d}&" in requests[1]


def test_broken_line_does_not_replay_earlier_events(watch, lines, docker):
    responses, _ = docker
    responses["/events"] = json.dumps(event("die", exitCode="1")).encode() + b"\n{broken\n"
    stream = watch.EventStream()
    for _ in range(2):
        with pytest.raises(ValueError):
            stream.read()
    assert [x["event"] for x in lines()] == ["die"]


@pytest.mark.parametrize(
    ("nano", "expected"),
    [(500_000_000, 100.0), (250_000_000, 200.0), (1_000_000_000, 50.0)],
)
def test_cpu_is_relative_to_the_limit(watch, nano, expected):
    # 7.5 s of CPU in 15 s is half a core.
    assert watch.cpu_percent_of_limit(stats(0, 0), stats(15, 7_500_000_000), nano) == expected


def test_cpu_counter_reset_is_skipped(watch):
    assert watch.cpu_percent_of_limit(stats(0, 9_000_000_000), stats(15, 10), 500_000_000) is None


def test_sampler_schedule(watch, lines, docker):
    responses, _ = docker
    responses["/containers/shch-app/json"] = app()
    sampler = watch.Sampler()
    for second in range(0, 61, 15):
        responses["/containers/abc/stats"] = stats(min(second, 59), second * 250_000_000)
        sampler.tick(1000.0 + second)
        sampler.tick(1001.0 + second)
    events = [x["event"] for x in lines()]
    assert events.count("heartbeat") == 2
    assert events.count("cpu") == 4
    assert all(x["appHealthy"] == 1 for x in lines() if x["event"] == "heartbeat")


def test_unhealthy_is_repeated_every_30_seconds(watch, lines, docker):
    responses, _ = docker
    responses["/containers/shch-app/json"] = app(health="unhealthy")
    responses["/containers/abc/stats"] = stats(1, 1)
    sampler = watch.Sampler()
    for second in range(0, 61, 15):
        sampler.tick(1000.0 + second)
    assert sum(x["event"] == "health_status" for x in lines()) == 3
    assert next(x for x in lines() if x["event"] == "heartbeat")["appHealthy"] == 0


@pytest.mark.parametrize("state", [None, app(running=False)])
def test_missing_or_stopped_app_still_sends_heartbeat(watch, lines, docker, state):
    responses, _ = docker
    if state:
        responses["/containers/shch-app/json"] = state
    watch.Sampler().tick(1000.0)
    assert [(x["event"], x["appHealthy"]) for x in lines()] == [("heartbeat", 0)]


def test_daemon_down_is_logged_and_survived(watch, lines, monkeypatch):
    monkeypatch.setattr(watch, "RETRY_SECONDS", 0.05)
    thread = threading.Thread(target=watch.main, daemon=True)
    thread.start()
    time.sleep(0.5)
    assert thread.is_alive()
    events = [x["event"] for x in lines()]
    assert len(events) > 3 and set(events) == {"daemon_unreachable"}
