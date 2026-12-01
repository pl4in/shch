import os
import subprocess

import pytest
from conftest import ROOT

DIGEST = "sha256:" + "a" * 64


@pytest.fixture
def host(tmp_path, fake):
    log = tmp_path / "log"
    run_dir = tmp_path / "run"
    marker = run_dir / "maintenance"
    fake(
        "docker",
        'echo "$1 $([[ -e "$SHCH_RUN_DIR/maintenance" ]] && echo planned) $*" >> "$LOG"\n'
        '[[ "$1" == pull && "${PULL_FAILS:-}" ]] && exit 1\nexit 0\n',
    )
    fake("curl", '[[ "${HEALTHY:-}" ]]')

    def run(*args, **env):
        result = subprocess.run(
            [ROOT / "host/shch-deploy", *(args or ("ghcr.io/x/y", DIGEST))],
            env={**os.environ, "LOG": str(log), "SHCH_RUN_DIR": str(run_dir),
                 "SHCH_SMOKE_SECONDS": "2", "SHCH_SETTLE_SECONDS": "0", **env},
            capture_output=True, text=True, timeout=30,
        )
        assert not marker.exists()
        return result, log.read_text().splitlines() if log.exists() else []

    return run


def test_healthy_image_is_started_hardened(host):
    result, calls = host(HEALTHY="1")
    assert result.returncode == 0, result.stderr
    started = next(c for c in calls if c.startswith("run "))
    for flag in (
        "--user 10001:10001", "--read-only", "--cap-drop ALL",
        "--security-opt no-new-privileges", "--memory 256m", "--cpus 0.5",
        "--pids-limit 100", "--restart unless-stopped", "--log-driver json-file",
        "max-size=10m", "max-file=3", "-p 127.0.0.1:8080:8080",
        "--network shch-net", f"ghcr.io/x/y@{DIGEST}",
    ):
        assert flag in started


def test_stop_is_marked_as_planned(host):
    _, calls = host(HEALTHY="1")
    assert next(c for c in calls if c.startswith("rm ")).startswith("rm planned")


def test_unhealthy_image_fails(host):
    result, _ = host()
    assert result.returncode == 1
    assert "smoke test failed" in result.stderr


def test_failed_pull_leaves_the_running_container(host):
    result, calls = host(PULL_FAILS="1", HEALTHY="1")
    assert result.returncode != 0
    assert [c.split()[0] for c in calls] == ["pull"]


def test_tag_is_refused(host):
    result, calls = host("ghcr.io/x/y", "latest")
    assert result.returncode == 2
    assert calls == []


def test_lock_is_released_even_if_docker_leaves_a_process(host, fake, tmp_path):
    fake("docker", '[[ "$1" == run ]] && { sleep 20 >/dev/null 2>&1 & }; exit 0')
    assert host(HEALTHY="1")[0].returncode == 0
    lock = tmp_path / "run/deploy.lock"
    assert subprocess.run(["flock", "-n", str(lock), "true"]).returncode == 0
