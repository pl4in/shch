import importlib.util
import json
import sys
from datetime import datetime, timezone

import pytest
from conftest import ROOT


@pytest.fixture
def status(monkeypatch):
    spec = importlib.util.spec_from_file_location("status", ROOT / "ci/status.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def responses(target="shch-app"):
    now = datetime(2026, 12, 2, 6, 0, tzinfo=timezone.utc)
    record = {
        "pk": {"S": "act#1"}, "ts": {"S": "2026-12-02T05:59:00.000+00:00"}, "ruleId": {"S": "R-01"},
        "detector": {"S": "ssh_auth_fail"}, "action": {"S": "ban_ip"}, "status": {"S": "Success"},
        "result": {"S": "ok"}, "trigger": {"S": "event"}, "target": {"S": target},
        "instanceId": {"S": "i-0123456789abcdef0"}, "alarmTs": {"S": "2026-12-02T05:58:58.000+0000"},
        "doneTs": {"S": "2026-12-02T05:59:01.500+00:00"}, "ssmCommandId": {"S": "abc"},
    }
    return {
        "describe-alarms": {"MetricAlarms": [{"AlarmName": "shch-ssh_auth_fail", "StateValue": "ALARM",
                                              "StateUpdatedTimestamp": "2026-12-02T05:58:58+00:00",
                                              "AlarmArn": "arn:aws:cloudwatch:ap-south-1:123456789012:alarm:x"}]},
        "get-metric-data": {"MetricDataResults": [
            {"Id": "cpu", "Timestamps": ["2026-12-02T05:55:00+00:00", "2026-12-02T05:50:00+00:00"], "Values": [4.0, 99.5]},
            {"Id": "health", "Timestamps": ["2026-12-02T05:59:00+00:00", "2026-12-02T05:58:00+00:00"], "Values": [1.0, 0.0]},
        ]},
        "scan": {"Items": [record]},
    }


def run(status, monkeypatch, tmp_path, target="shch-app"):
    data = responses(target)
    monkeypatch.setattr(status, "aws", lambda *args: data[args[1]])
    monkeypatch.setattr(sys, "argv", ["status.py", str(tmp_path)])
    return status.main()


def test_builds_public_status(status, monkeypatch, tmp_path):
    assert run(status, monkeypatch, tmp_path) == 0
    text = (tmp_path / "status.json").read_text()
    data = json.loads(text)
    assert [p["pctOfLimit"] for p in data["cpu24h"]] == [99.5, 4.0]
    assert data["health"] == {"appHealthy": True, "lastHeartbeat": "2026-12-02T05:59:00Z"}
    assert data["detectors"][0] == {"name": "ssh_auth_fail", "state": "ALARM", "since": "2026-12-02T05:58:58Z"}
    assert data["recent"][0]["latencySec"] == 3.5 and data["last24h"][0]["count"] == 1
    for secret in ("i-0123456789abcdef0", "123456789012", "arn:aws", "abc"):
        assert secret not in text


def test_refuses_to_publish_an_address(status, monkeypatch, tmp_path):
    monkeypatch.setattr(status, "FORBIDDEN", status.FORBIDDEN)
    data = responses()
    data["scan"]["Items"][0]["detector"] = {"S": "seen 8.8.4.4"}
    monkeypatch.setattr(status, "aws", lambda *args: data[args[1]])
    monkeypatch.setattr(sys, "argv", ["status.py", str(tmp_path)])
    assert status.main() == 1
    assert not (tmp_path / "status.json").exists()
