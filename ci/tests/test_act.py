import hashlib
import importlib.util
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import pytest
from conftest import ROOT

ATTACKER = "8.8.4.4"
BAN = {"threshold": 5, "windowSec": 600, "banSec": 900}
QUARANTINE = {"threshold": 3, "windowSec": 600}


def ago(seconds):
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds)).isoformat()


@pytest.fixture
def host(tmp_path, fake):
    """Runs the real script against a scratch root with fake host commands."""
    for folder in ("var/log/shch", "etc/shch", "var/lib/shch", "run/shch"):
        (tmp_path / folder).mkdir(parents=True)
    (tmp_path / "var/log/auth.log").touch()
    (tmp_path / "etc/shch/allowlist").touch()
    calls = tmp_path / "calls"
    calls.touch()
    rules = tmp_path / "rules"
    rules.touch()
    # iptables keeps its rules in a file, so -C and duplicates behave.
    fake("iptables", f"""
echo "iptables $*" >> {calls}
shift
case "$1" in
  -n) grep -qx "N $3" {rules} ;;
  -N) echo "N $2" >> {rules} ;;
  -C) shift; grep -qxF "$*" {rules} ;;
  -I) echo "$2 $4 $5" >> {rules} ;;
  -A) shift; echo "$*" >> {rules} ;;
  -D) shift; grep -vxF "$*" {rules} > {rules}.n; mv {rules}.n {rules} ;;
esac
""")
    fake("systemd-run", f'echo "systemd-run $*" >> {calls}\n[[ ! -e {tmp_path}/no-timers ]]')
    fake("docker", f"""
echo "docker $*" >> {calls}
case "$1" in
  container)
    if [[ "$3" == *quarantined* && -s {tmp_path}/after ]]; then cat {tmp_path}/after
    elif [[ -s {tmp_path}/inspect ]]; then cat {tmp_path}/inspect
    else exit 1; fi ;;
  logs) echo log ;;
  export) echo tar > "$3" ;;
  update) [[ ! -e {tmp_path}/update-fails ]] ;;
esac
""")

    class Host:
        root = tmp_path

        def container(self, health="healthy", nano=500_000_000):
            (tmp_path / "inspect").write_text(json.dumps([{
                "Id": "abc", "State": {"Health": {"Status": health}},
                "HostConfig": {"NanoCpus": nano},
                "NetworkSettings": {"Networks": {"shch-net": {}, "extra": {}}},
            }]))

        def after_quarantine(self, networks=(), running=False):
            (tmp_path / "after").write_text(json.dumps([{
                "State": {"Running": running}, "NetworkSettings": {"Networks": dict.fromkeys(networks, {})}}]))

        def failures(self, count, address=ATTACKER, age=10, text="Invalid user x from {} port 4242"):
            with (tmp_path / "var/log/auth.log").open("a") as log:
                for _ in range(count):
                    log.write(f"{ago(age)} ip-10-20-0-5 sshd[99]: {text.format(address)}\n")

        def crashes(self, count, event="die", age=10, name="shch-app"):
            with (tmp_path / "var/log/shch/docker-events.jsonl").open("a") as log:
                for _ in range(count):
                    log.write(json.dumps({"ts": ago(age), "event": event, "container": name}) + "\n")

        def cpu(self, *percents, age=5):
            with (tmp_path / "var/log/shch/docker-events.jsonl").open("a") as log:
                for percent in percents:
                    log.write(json.dumps({"ts": ago(age), "event": "cpu", "container": "shch-app",
                                          "cpuPctOfLimit": percent}) + "\n")

        def act(self, action, params=None, target="shch-app", raw=None):
            import os
            result = subprocess.run(
                [sys.executable, ROOT / "host/shch_act.py"],
                env={"PATH": os.environ["PATH"], "SHCH_ROOT": str(tmp_path), "SSM_action": action,
                     "SSM_target": target, "SSM_paramsJson": json.dumps(params or {}) if raw is None else raw,
                     "SSM_ruleId": "R-01", "SSM_actionId": "01JE0000000000000000000000"},
                capture_output=True, text=True, timeout=60,
            )
            lines = (tmp_path / "var/log/shch/actions.jsonl").read_text().splitlines()
            return result.returncode, json.loads(lines[-1]), len(lines)

        def rules(self):
            return rules.read_text().splitlines()

        def calls(self):
            return calls.read_text().splitlines()

    return Host()


def drop(address):
    return f"SHCH-BAN -s {address} -j DROP"


def test_ban(host):
    host.failures(5)
    code, line, count = host.act("ban_ip", BAN, "host")
    assert (code, line["result"], count) == (0, "ok", 1)
    assert drop(ATTACKER) in host.rules() and "INPUT -j SHCH-BAN" in host.rules()
    assert any("--on-active=900" in c and "-D SHCH-BAN" in c for c in host.calls())


def test_second_ban_is_a_noop(host):
    host.failures(5)
    host.act("ban_ip", BAN, "host")
    assert host.act("ban_ip", BAN, "host")[1]["result"] == "noop"
    assert host.rules().count(drop(ATTACKER)) == 1


@pytest.mark.parametrize(("count", "age"), [(4, 10), (9, 601)])
def test_too_few_or_too_old_failures(host, count, age):
    host.failures(count, age=age)
    assert host.act("ban_ip", BAN, "host")[1]["result"] == "noop"
    assert drop(ATTACKER) not in host.rules()


def test_failures_before_a_reset_do_not_count(host):
    host.failures(9, age=60)
    (host.root / "var/lib/shch/reset_at").write_text(str(datetime.now().timestamp() - 30))
    assert host.act("ban_ip", BAN, "host")[1]["result"] == "noop"


def test_allowlisted_address(host):
    (host.root / "etc/shch/allowlist").write_text(f"{ATTACKER}  # operator\n")
    host.failures(10)
    code, line, _ = host.act("ban_ip", BAN, "host")
    assert (code, line["result"]) == (0, "skipped_allowlist")
    assert host.rules() == []


@pytest.mark.parametrize("address", ["127.0.0.1", "10.20.0.5", "192.168.1.1", "172.16.0.9", "169.254.169.254", "999.1.1.1"])
def test_local_addresses_are_never_banned(host, address):
    host.failures(10, address)
    assert host.act("ban_ip", BAN, "host")[1]["result"] == "noop"
    assert host.rules() == []


def test_username_cannot_frame_another_address(host):
    host.failures(10, text="Invalid user a from 1.1.1.1 port 22 from {} port 4242")
    host.act("ban_ip", BAN, "host")
    assert drop(ATTACKER) in host.rules() and drop("1.1.1.1") not in host.rules()


def test_other_programs_cannot_trigger_a_ban(host):
    with (host.root / "var/log/auth.log").open("a") as log:
        for _ in range(10):
            log.write(f"{ago(5)} h sudo[1]: sshd[9]: Invalid user x from 1.1.1.1 port 22\n")
    assert host.act("ban_ip", BAN, "host")[1]["result"] == "noop"


def test_disallowed_user_counts(host):
    host.failures(5, text="User root from {} not allowed because not listed in AllowUsers")
    assert host.act("ban_ip", BAN, "host")[1]["result"] == "ok"


def test_ban_without_a_timer_is_undone(host):
    (host.root / "no-timers").touch()
    host.failures(5)
    code, line, _ = host.act("ban_ip", BAN, "host")
    assert (code, line["result"]) == (1, "error")
    assert drop(ATTACKER) not in host.rules()


@pytest.mark.parametrize(("health", "result"), [("unhealthy", "ok"), ("healthy", "noop"), ("starting", "noop")])
def test_restart_only_when_unhealthy(host, health, result):
    host.container(health)
    assert host.act("restart_container")[1]["result"] == result
    assert ("docker restart -t 10 shch-app" in host.calls()) == (result == "ok")


@pytest.mark.parametrize(("nano", "result"), [(500_000_000, "ok"), (0, "ok"), (250_000_000, "noop"), (100_000_000, "noop")])
def test_throttle_never_raises_the_limit(host, nano, result):
    host.container(nano=nano)
    host.cpu(100.0)
    assert host.act("throttle_container", {"cpus": 0.25})[1]["result"] == result
    assert ("docker update --cpus 0.25 shch-app" in host.calls()) == (result == "ok")


@pytest.mark.parametrize(
    "setup",
    [lambda h: None, lambda h: h.cpu(100.0, 3.0), lambda h: h.cpu(100.0, age=46),
     lambda h: (h.cpu(100.0, age=30), (h.root / "var/lib/shch/reset_at").write_text(str(datetime.now().timestamp() - 10)))],
    ids=["no samples", "already recovered", "stale sample", "before reset"],
)
def test_throttle_only_while_cpu_is_high(host, setup):
    host.container()
    setup(host)
    assert host.act("throttle_container", {"cpus": 0.25})[1]["result"] == "noop"
    assert not any("docker update" in c for c in host.calls())


def test_failed_command_is_reported(host):
    host.container()
    host.cpu(100.0)
    (host.root / "update-fails").touch()
    code, line, _ = host.act("throttle_container", {"cpus": 0.25})
    assert (code, line["result"]) == (1, "error")


def test_quarantine(host):
    host.container()
    host.after_quarantine()
    host.crashes(3)
    code, line, _ = host.act("quarantine_container", QUARANTINE)
    assert (code, line["result"]) == (0, "ok")
    steps = [c.split()[1] for c in host.calls() if c.startswith("docker")]
    assert steps == ["container", "update", "network", "network", "stop", "rename", "logs", "export", "container"]
    assert not any(" rm " in f"{c} " for c in host.calls())
    (folder,) = (host.root / "var/lib/shch/quarantine").iterdir()
    assert folder.stat().st_mode & 0o777 == 0o700
    state = json.loads((folder / "state.json").read_text())
    assert state["quarantined"] is True and state["container"].startswith("shch-app-quarantined-")
    sums = dict(reversed(s.split("  ")) for s in (folder / "SHA256SUMS").read_text().splitlines())
    assert set(sums) == {"state.json", "inspect.json", "logs.txt", "filesystem.tar"}
    for name, digest in sums.items():
        assert hashlib.sha256((folder / name).read_bytes()).hexdigest() == digest


@pytest.mark.parametrize(("networks", "running"), [(["shch-net"], False), ([], True)])
def test_incomplete_isolation_is_an_error(host, networks, running):
    host.container()
    host.after_quarantine(networks, running)
    host.crashes(3)
    code, line, _ = host.act("quarantine_container", QUARANTINE)
    assert (code, line["result"]) == (1, "error") and "not isolated" in line["detail"]
    assert "docker stop -t 10 shch-app" in host.calls()


@pytest.mark.parametrize(
    "setup",
    [
        lambda h: h.crashes(2),
        lambda h: h.crashes(5, event="die_planned"),
        lambda h: h.crashes(5, age=601),
        lambda h: h.crashes(5, name="other"),
        lambda h: (h.crashes(5, age=60), (h.root / "var/lib/shch/reset_at").write_text(
            str(datetime.now().timestamp() - 30))),
    ],
    ids=["too few", "planned", "too old", "other container", "before reset"],
)
def test_quarantine_needs_recent_real_crashes(host, setup):
    host.container()
    setup(host)
    assert host.act("quarantine_container", QUARANTINE)[1]["result"] == "noop"
    assert not any("rename" in c for c in host.calls())


@pytest.mark.parametrize("action", ["restart_container", "quarantine_container"])
def test_missing_container_is_a_noop(host, action):
    host.crashes(5)
    assert host.act(action, QUARANTINE if "quarantine" in action else {})[1]["result"] == "noop"


@pytest.mark.parametrize(("configured", "detail"), [(True, "notified"), (False, "sns_not_configured")])
def test_alert_only(host, configured, detail):
    assert host.act("alert_only", {"snsConfigured": configured}, "host")[1]["detail"] == detail


@pytest.mark.parametrize(
    ("action", "target", "raw"),
    [
        ("rm_rf", "host", "{}"),
        ("", "", ""),
        ("restart_container", "other", "{}"),
        ("restart_container", "shch-app", "'; touch /tmp/pwned; '"),
        ("restart_container", "shch-app", '{"x":1}'),
        ("restart_container", "shch-app", "[]"),
        ("throttle_container", "shch-app", '{"cpus":2}'),
        ("throttle_container", "shch-app", '{"cpus":"0.25; id"}'),
        ("throttle_container", "shch-app", '{"cpus":true}'),
        ("throttle_container", "shch-app", '{"cpus":NaN}'),
        ("ban_ip", "host", '{"threshold":0,"windowSec":600,"banSec":900}'),
        ("ban_ip", "host", '{"threshold":5,"windowSec":600}'),
        ("alert_only", "host", "{}"),
    ],
)
def test_bad_requests_are_rejected_and_logged_once(host, action, target, raw):
    code, line, count = host.act(action, target=target, raw=raw)
    assert (code, line["result"], count) == (2, "rejected", 1)
    assert host.calls() == []


def test_log_line_cannot_be_broken_by_input(host):
    code, line, count = host.act("x\n" + "y" * 5000, raw="{}")
    assert code == 2 and count == 1 and len(line["action"]) == 64


def test_rule_file_parameters_are_accepted(host):
    """Every rule the pipeline can publish must pass the script's own checks."""
    import rules

    spec = importlib.util.spec_from_file_location("shch_act", ROOT / "host/shch_act.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    for rule in rules.load()["rules"]:
        params = dict(rule["params"])
        if rule["action"] == "alert_only":
            params["snsConfigured"] = False
        _, target, checks, _ = module.ACTIONS[rule["action"]]
        assert target == rule["target"]
        module.check_params(json.dumps(params), checks)
