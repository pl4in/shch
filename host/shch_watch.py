"""shch-watch: writes the app container's Docker events as JSON lines (FR-16).

Talks to the Docker API over its Unix socket with the standard library only.
"""

import http.client
import json
import os
import socket
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

SOCKET = os.environ.get("SHCH_DOCKER_SOCKET", "/var/run/docker.sock")
OUTPUT = Path(os.environ.get("SHCH_EVENTS_FILE", "/var/log/shch/docker-events.jsonl"))
MAINTENANCE = Path(os.environ.get("SHCH_RUN_DIR", "/run/shch")) / "maintenance"
APP = "shch-app"

CPU_SECONDS = 15
HEARTBEAT_SECONDS = 60
UNHEALTHY_REPEAT_SECONDS = 30
RETRY_SECONDS = 10
MAINTENANCE_MAX_SECONDS = 300


class DockerConnection(http.client.HTTPConnection):
    def __init__(self, timeout: float | None):
        super().__init__("docker", timeout=timeout)

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(SOCKET)


def get(path: str) -> dict | None:
    """Returns the decoded response, or None on 404."""
    connection = DockerConnection(timeout=10)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        body = response.read()
        if response.status == 404:
            return None
        if response.status != 200:
            raise OSError(f"docker returned {response.status}")
        return json.loads(body)
    finally:
        connection.close()


_write_lock = threading.Lock()


def emit(event: str, **fields) -> None:
    now = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    line = json.dumps({"ts": now, "event": event, **fields}, separators=(",", ":"))
    # Opened per write, so logrotate can rename the file at any time.
    with _write_lock, OUTPUT.open("a") as out:
        out.write(line + "\n")


def in_maintenance() -> bool:
    try:
        return time.time() - MAINTENANCE.stat().st_mtime < MAINTENANCE_MAX_SECONDS
    except FileNotFoundError:
        return False


def handle_event(event: dict) -> None:
    attributes = event.get("Actor", {}).get("Attributes", {})
    if attributes.get("name") != APP:
        return
    action = event.get("Action", "")
    if action == "die":
        emit(
            "die_planned" if in_maintenance() else "die",
            container=APP,
            exitCode=int(attributes.get("exitCode", -1)),
        )
    elif action == "restart":
        emit("restart", container=APP)
    elif action.startswith("health_status:"):
        status = action.partition(":")[2].strip()
        if status in ("healthy", "unhealthy"):
            emit("health_status", container=APP, status=status)


class EventStream:
    def __init__(self) -> None:
        # Integer nanoseconds: a float cannot hold this precision.
        self.since = time.time_ns()

    def read(self) -> None:
        """Handles events until the stream ends."""
        filters = quote(json.dumps({"type": ["container"], "event": ["die", "restart", "health_status"]}))
        since = f"{self.since // 10**9}.{self.since % 10**9:09d}"
        connection = DockerConnection(timeout=None)
        try:
            connection.request("GET", f"/events?since={since}&filters={filters}")
            response = connection.getresponse()
            if response.status != 200:
                raise OSError(f"docker returned {response.status}")
            while line := response.readline():
                if not line.strip():
                    continue
                event = json.loads(line)
                # Skips anything replayed after a reconnect: a repeated die
                # would count as another crash.
                if event.get("timeNano", 0) < self.since:
                    continue
                self.since = event["timeNano"] + 1
                handle_event(event)
        finally:
            connection.close()


def watch_events() -> None:
    stream = EventStream()
    while True:
        try:
            stream.read()
        except Exception as error:  # this thread must never end
            emit("daemon_unreachable", detail=type(error).__name__)
        # A clean end also means the daemon went away.
        time.sleep(RETRY_SECONDS)


def cpu_percent_of_limit(previous: dict, current: dict, nano_cpus: int) -> float | None:
    """CPU used between two stats samples, as a percentage of the limit."""

    def read(sample: dict) -> float:
        return datetime.fromisoformat(sample["read"][:26].rstrip("Z") + "+00:00").timestamp()

    elapsed = read(current) - read(previous)
    used = current["cpu_stats"]["cpu_usage"]["total_usage"] - previous["cpu_stats"]["cpu_usage"]["total_usage"]
    if elapsed <= 0 or used < 0:
        return None  # container restarted between samples
    limit = nano_cpus / 1e9 if nano_cpus else (os.cpu_count() or 1)
    return round(used / 1e9 / elapsed / limit * 100, 1)


class Sampler:
    """Periodic work: CPU samples, repeated unhealthy reports, heartbeats."""

    def __init__(self) -> None:
        self.next_cpu = 0.0
        self.next_heartbeat = 0.0
        self.next_unhealthy = 0.0
        self.sample: dict | None = None
        self.sample_id = ""

    def tick(self, now: float) -> None:
        if now < min(self.next_cpu, self.next_heartbeat):
            return
        info = get(f"/containers/{APP}/json")
        state = info["State"] if info else {}
        running = bool(state.get("Running"))
        health = state.get("Health", {}).get("Status")

        if now >= self.next_heartbeat:
            self.next_heartbeat = now + HEARTBEAT_SECONDS
            emit("heartbeat", appHealthy=int(running and health == "healthy"))

        if now >= self.next_cpu:
            self.next_cpu = now + CPU_SECONDS
            # Docker reports only the transition; repeat it while it lasts.
            if running and health == "unhealthy":
                if now >= self.next_unhealthy:
                    self.next_unhealthy = now + UNHEALTHY_REPEAT_SECONDS
                    emit("health_status", container=APP, status="unhealthy")
            else:
                self.next_unhealthy = 0.0
            self.sample_cpu(info if running else None)

    def sample_cpu(self, info: dict | None) -> None:
        stats = get(f"/containers/{info['Id']}/stats?stream=false&one-shot=true") if info else None
        if not stats or not info:
            self.sample = None
            return
        if self.sample and self.sample_id == info["Id"]:
            percent = cpu_percent_of_limit(self.sample, stats, info["HostConfig"].get("NanoCpus") or 0)
            if percent is not None:
                emit("cpu", container=APP, cpuPctOfLimit=percent)
        self.sample, self.sample_id = stats, info["Id"]


def main() -> int:
    threading.Thread(target=watch_events, daemon=True).start()
    sampler = Sampler()
    while True:
        try:
            sampler.tick(time.monotonic())
            time.sleep(1)
        except (OSError, http.client.HTTPException, ValueError, KeyError) as error:
            emit("daemon_unreachable", detail=type(error).__name__)
            time.sleep(RETRY_SECONDS)


if __name__ == "__main__":
    sys.exit(main())
