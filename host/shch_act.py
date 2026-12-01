#!/usr/bin/python3 -I
"""shch-act: performs one remediation action on the host (FR-21 to FR-26).

Input comes only from environment variables set by the SSM document, so no
value is ever interpreted by a shell. Every call appends exactly one line to
actions.jsonl.
"""

import fcntl
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(os.environ.get("SHCH_ROOT", "/"))
ACTIONS_LOG = ROOT / "var/log/shch/actions.jsonl"
EVENTS_LOG = ROOT / "var/log/shch/docker-events.jsonl"
AUTH_LOG = ROOT / "var/log/auth.log"
ALLOWLIST = ROOT / "etc/shch/allowlist"
QUARANTINE = ROOT / "var/lib/shch/quarantine"
RESET_MARK = ROOT / "var/lib/shch/reset_at"
DEPLOY_LOCK = ROOT / "run/shch/deploy.lock"

APP = "shch-app"
CHAIN = "SHCH-BAN"
MAX_DETAIL = 500
CPU_HIGH_PERCENT = 80  # same as detector D-03
CPU_SAMPLE_MAX_AGE = 45

# Usernames are chosen by the attacker and may contain "from 1.2.3.4 port 22",
# so the address is taken from the end of the line only.
AUTH_FAILURES = (
    re.compile(r"^(\S+) \S+ sshd(?:-session)?\[\d+\]: Invalid user .*from (\d+\.\d+\.\d+\.\d+) port \d+$"),
    re.compile(
        r"^(\S+) \S+ sshd(?:-session)?\[\d+\]: User .*from (\d+\.\d+\.\d+\.\d+) "
        r"not allowed because not listed in AllowUsers$"
    ),
)


class Rejected(Exception):
    """The request is not allowed."""


class Failed(Exception):
    """The action was allowed but did not work."""


def run(*command: str, check: bool = True) -> str:
    result = subprocess.run(command, capture_output=True, text=True, timeout=90)
    if check and result.returncode != 0:
        raise Failed(f"{command[0]} {command[1]}: {result.stderr.strip()[:200]}")
    return result.stdout if result.returncode == 0 else ""


def inspect(name: str = APP) -> dict | None:
    output = run("docker", "container", "inspect", name, check=False)
    return json.loads(output)[0] if output else None


# --- actions: each returns (result, detail) -------------------------------


def ban_ip(params: dict) -> tuple[str, str]:
    cutoff = max(time.time() - params["windowSec"], reset_time())
    failures: Counter[str] = Counter()
    with AUTH_LOG.open(errors="replace") as log:
        for line in log:
            for pattern in AUTH_FAILURES:
                if match := pattern.match(line.rstrip("\n")):
                    try:
                        when = datetime.fromisoformat(match[1]).timestamp()
                    except ValueError:
                        continue
                    if when >= cutoff:
                        failures[match[2]] += 1
    allowed = {line.split("#")[0].strip() for line in ALLOWLIST.read_text().splitlines()} if ALLOWLIST.exists() else set()

    banned, skipped = [], []
    for address, count in failures.items():
        if count < params["threshold"]:
            continue
        if address in allowed:
            skipped.append(address)
            continue
        try:
            if not ipaddress.IPv4Address(address).is_global:
                continue  # loopback, RFC 1918 and other non-routable ranges
        except ValueError:
            continue
        if add_ban(address, params["banSec"]):
            banned.append(address)
    if banned:
        return "ok", "banned " + " ".join(banned)
    if skipped:
        return "skipped_allowlist", " ".join(skipped)
    return "noop", "no address to ban"


def add_ban(address: str, seconds: int) -> bool:
    if subprocess.run(["iptables", "-w", "-n", "-L", CHAIN], capture_output=True).returncode != 0:
        run("iptables", "-w", "-N", CHAIN)
    if subprocess.run(["iptables", "-w", "-C", "INPUT", "-j", CHAIN], capture_output=True).returncode != 0:
        run("iptables", "-w", "-I", "INPUT", "1", "-j", CHAIN)
    rule = [CHAIN, "-s", address, "-j", "DROP"]
    if subprocess.run(["iptables", "-w", "-C", *rule], capture_output=True).returncode == 0:
        return False
    run("iptables", "-w", "-A", *rule)
    try:
        unit = f"shch-unban-{address.replace('.', '-')}-{time.time_ns()}"
        run("systemd-run", "--quiet", "--collect", f"--unit={unit}", f"--on-active={seconds}",
            "--timer-property=AccuracySec=1s", "iptables", "-w", "-D", *rule)
    except Failed:
        # Never leave a ban that nothing will lift.
        run("iptables", "-w", "-D", *rule, check=False)
        raise
    return True


def restart_container(_: dict) -> tuple[str, str]:
    info = inspect()
    if not info:
        return "noop", "container not found"
    if info["State"].get("Health", {}).get("Status") != "unhealthy":
        return "noop", "container is not unhealthy"
    run("docker", "restart", "-t", "10", APP)
    return "ok", "restarted"


def read_events() -> list[dict]:
    """Events for the app container, oldest first, with a numeric time added."""
    events = []
    for path in (EVENTS_LOG.with_name(EVENTS_LOG.name + ".1"), EVENTS_LOG):
        if not path.exists():
            continue
        for line in path.read_text(errors="replace").splitlines():
            try:
                event = json.loads(line)
                if event["container"] == APP:
                    events.append({**event, "time": datetime.fromisoformat(event["ts"]).timestamp()})
            except (ValueError, KeyError, TypeError):
                continue
    return events


def reset_time() -> float:
    return float(RESET_MARK.read_text()) if RESET_MARK.exists() else 0.0


def throttle_container(params: dict) -> tuple[str, str]:
    info = inspect()
    if not info:
        return "noop", "container not found"
    # The alarm can outlast the load, so look at the latest sample.
    since = max(time.time() - CPU_SAMPLE_MAX_AGE, reset_time())
    samples = [e["cpuPctOfLimit"] for e in read_events() if e["event"] == "cpu" and e["time"] >= since]
    if not samples or samples[-1] <= CPU_HIGH_PERCENT:
        return "noop", "cpu is not high now"
    current = (info["HostConfig"].get("NanoCpus") or 0) / 1e9
    if current and current <= params["cpus"]:
        return "noop", f"already limited to {current:g}"
    run("docker", "update", "--cpus", f"{params['cpus']:g}", APP)
    return "ok", f"cpus {current:g} to {params['cpus']:g}"


def recent_crashes(window: int) -> int:
    since = max(time.time() - window, reset_time())
    return sum(e["event"] == "die" and e["time"] >= since for e in read_events())


def quarantine_container(params: dict) -> tuple[str, str]:
    info = inspect()
    if not info:
        return "noop", "container not found"
    crashes = recent_crashes(params["windowSec"])
    if crashes < params["threshold"]:
        return "noop", f"{crashes} recent crashes"

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    folder = QUARANTINE / stamp
    folder.mkdir(parents=True, mode=0o700)
    # Contain first, then collect evidence (FR-23, FR-24).
    run("docker", "update", "--restart", "no", APP)
    for network in info["NetworkSettings"]["Networks"]:
        run("docker", "network", "disconnect", "-f", network, APP, check=False)
    run("docker", "stop", "-t", "10", APP)
    name = f"{APP}-quarantined-{stamp}"
    run("docker", "rename", APP, name)

    (folder / "state.json").write_text(
        json.dumps({"quarantined": True, "container": name, "id": info["Id"], "at": stamp, "crashes": crashes}) + "\n"
    )
    (folder / "inspect.json").write_text(json.dumps(info, indent=2) + "\n")
    with (folder / "logs.txt").open("w") as out:
        subprocess.run(["docker", "logs", "--timestamps", name], stdout=out, stderr=subprocess.STDOUT, timeout=60)
    run("docker", "export", "-o", str(folder / "filesystem.tar"), name)
    sums = []
    for path in sorted(folder.iterdir()):
        with path.open("rb") as data:
            sums.append(f"{hashlib.file_digest(data, 'sha256').hexdigest()}  {path.name}\n")
    (folder / "SHA256SUMS").write_text("".join(sums))

    after = inspect(name)
    left = set(info["NetworkSettings"]["Networks"]) & set(after["NetworkSettings"]["Networks"]) if after else set()
    if not after or left or after["State"].get("Running"):
        raise Failed(f"not isolated: networks {sorted(left)}")
    return "ok", f"quarantined as {name}"


def alert_only(params: dict) -> tuple[str, str]:
    return "ok", "notified" if params.get("snsConfigured") else "sns_not_configured"


# --- validation -----------------------------------------------------------

INTEGER, NUMBER, BOOLEAN = "integer", "number", "boolean"
# action: (function, target, {param: (kind, low, high)}, changes the container)
ACTIONS = {
    "ban_ip": (ban_ip, "host", {"threshold": (INTEGER, 1, 1000), "windowSec": (INTEGER, 60, 3600),
                                "banSec": (INTEGER, 60, 86400)}, False),
    "restart_container": (restart_container, APP, {}, True),
    "throttle_container": (throttle_container, APP, {"cpus": (NUMBER, 0.05, 0.5)}, True),
    "quarantine_container": (quarantine_container, APP, {"threshold": (INTEGER, 1, 100),
                                                         "windowSec": (INTEGER, 60, 3600)}, True),
    "alert_only": (alert_only, "host", {"snsConfigured": (BOOLEAN, 0, 1)}, False),
}


def check_params(text: str, spec: dict) -> dict:
    try:
        params = json.loads(text)
    except ValueError:
        raise Rejected("paramsJson is not JSON") from None
    if not isinstance(params, dict) or set(params) != set(spec):
        raise Rejected("unexpected parameters")
    for key, (kind, low, high) in spec.items():
        value = params[key]
        valid = (
            isinstance(value, bool) if kind == BOOLEAN
            else not isinstance(value, bool) and isinstance(value, int if kind == INTEGER else (int, float))
        )
        if not valid or not low <= value <= high:
            raise Rejected(f"bad value for {key}")
    return params


def perform(action: str, target: str, params_json: str) -> tuple[str, str]:
    if action not in ACTIONS:
        raise Rejected("unknown action")
    function, wanted_target, spec, changes_container = ACTIONS[action]
    if target != wanted_target:
        raise Rejected("wrong target")
    params = check_params(params_json, spec)
    if not changes_container:
        return function(params)
    # Never act on the container in the middle of a deploy.
    DEPLOY_LOCK.parent.mkdir(parents=True, exist_ok=True)
    with DEPLOY_LOCK.open("a") as lock:
        for _ in range(60):
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                time.sleep(1)
        else:
            raise Failed("a deploy is in progress")
        return function(params)


def printable(value: str, limit: int) -> str:
    return "".join(c if c.isprintable() else "?" for c in value)[:limit]


def main() -> int:
    # Agents too old for ENV_VAR leave these unset, which is rejected below.
    values = {key: os.environ.get(f"SSM_{key}", "") for key in ("action", "target", "paramsJson", "ruleId", "actionId")}
    try:
        result, detail = perform(values["action"], values["target"], values["paramsJson"])
        code = 0
    except Rejected as error:
        result, detail, code = "rejected", str(error), 2
    except Exception as error:  # the log line must be written whatever happens
        result, detail, code = "error", f"{type(error).__name__}: {error}", 1
    line = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "actionId": printable(values["actionId"], 40),
        "ruleId": printable(values["ruleId"], 10),
        "action": printable(values["action"], 64),
        "target": printable(values["target"], 64),
        "result": result,
        "detail": printable(detail, MAX_DETAIL),
    }
    ACTIONS_LOG.parent.mkdir(parents=True, exist_ok=True)
    with ACTIONS_LOG.open("a") as out:
        out.write(json.dumps(line, separators=(",", ":")) + "\n")
    print(json.dumps({"result": result, "detail": line["detail"]}))
    return code


if __name__ == "__main__":
    sys.exit(main())
