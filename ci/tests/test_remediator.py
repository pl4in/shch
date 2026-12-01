import importlib.util
import json
import re
import sys
import time
import types
from datetime import datetime, timezone

import pytest
import rules as rule_file
from conftest import ROOT


class Conditional(Exception):
    pass


class NotYet(Exception):
    pass


class Aws:
    """Stands in for all four clients and keeps DynamoDB items by key."""

    def __init__(self):
        self.items, self.sent, self.published, self.alarms = {}, [], [], []
        self.rules = json.dumps(rule_file.load())
        self.outcomes = [{"Status": "Success", "StandardOutputContent": '{"result":"ok"}'}]
        self.send_error = self.put_error = None
        self.exceptions = types.SimpleNamespace(ConditionalCheckFailedException=Conditional, InvocationDoesNotExist=NotYet)

    def get_parameter(self, Name):
        assert Name == "/shch/rules"
        return {"Parameter": {"Value": self.rules}}

    def put_item(self, TableName, Item, ConditionExpression=None, ExpressionAttributeNames=None, ExpressionAttributeValues=None):
        if self.put_error:
            raise self.put_error
        key = Item["pk"]["S"]
        if ConditionExpression:
            assert ConditionExpression == "attribute_not_exists(pk) OR #ttl <= :now"
            old = self.items.get(key)
            if old and int(old["ttl"]["N"]) > int(ExpressionAttributeValues[":now"]["N"]):
                raise Conditional
        self.items[key] = Item

    def send_command(self, **kwargs):
        if self.send_error:
            raise self.send_error
        self.sent.append(kwargs)
        return {"Command": {"CommandId": "cmd-1"}}

    def get_command_invocation(self, CommandId, InstanceId):
        outcome = self.outcomes.pop(0) if len(self.outcomes) > 1 else self.outcomes[0]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    def describe_alarms(self, AlarmNames, StateValue):
        assert StateValue == "ALARM" and len(AlarmNames) == 5
        return {"MetricAlarms": self.alarms}

    def publish(self, **kwargs):
        self.published.append(kwargs)

    def records(self):
        return [{k: v["S"] for k, v in i.items() if "S" in v} for k, i in self.items.items() if k.startswith("act#")]


class Context:
    def __init__(self, seconds=180):
        self.seconds = seconds

    def get_remaining_time_in_millis(self):
        return self.seconds * 1000


@pytest.fixture
def aws():
    return Aws()


@pytest.fixture
def fn(aws, monkeypatch):
    monkeypatch.setitem(sys.modules, "boto3", types.SimpleNamespace(client=lambda _: aws))
    monkeypatch.setenv("TABLE", "shch-actions")
    monkeypatch.setenv("INSTANCE_ID", "i-0123456789abcdef0")
    monkeypatch.delenv("TOPIC_ARN", raising=False)
    spec = importlib.util.spec_from_file_location("remediator", ROOT / "lambda/remediator.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module.time, "sleep", lambda _: None)
    return module


def alarm(name, value="ALARM"):
    return {"detail": {"alarmName": f"shch-{name}", "state": {"value": value, "timestamp": "2026-12-02T00:00:00.000+0000"}}}


def in_alarm(*names):
    return [{"AlarmName": f"shch-{n}", "StateUpdatedTimestamp": datetime(2026, 12, 2, tzinfo=timezone.utc)} for n in names]


@pytest.mark.parametrize(
    ("detector", "rule", "action"),
    [("ssh_auth_fail", "R-01", "ban_ip"), ("container_die", "R-02", "quarantine_container"),
     ("container_cpu", "R-03", "throttle_container"), ("container_unhealthy", "R-04", "restart_container"),
     ("sensitive_file_change", "R-05", "alert_only")],
)
def test_each_detector_runs_its_action(fn, aws, detector, rule, action):
    fn.handler(alarm(detector), Context())
    (sent,) = aws.sent
    assert sent["DocumentName"] == "shch-act" and sent["InstanceIds"] == ["i-0123456789abcdef0"]
    assert sent["Parameters"]["action"] == [action] and sent["Parameters"]["ruleId"] == [rule]
    (record,) = aws.records()
    assert record["status"] == "Success" and record["result"] == "ok" and record["trigger"] == "event"
    assert record["pk"] == "act#" + sent["Parameters"]["actionId"][0]
    assert record["alarmTs"] == "2026-12-02T00:00:00.000+0000" and record["ssmCommandId"] == "cmd-1"


def test_action_id_matches_the_document_pattern(fn):
    pattern = re.compile(r"^[0-9A-HJKMNP-TV-Z]{26}$")
    ids = {fn.ulid() for _ in range(200)}
    assert len(ids) == 200 and all(pattern.match(i) for i in ids)
    assert f'allowedPattern    = "{pattern.pattern}"' in (ROOT / "infra/remediator.tf").read_text()


def test_cooldown_suppresses_and_sends_nothing(fn, aws):
    fn.handler(alarm("container_cpu"), Context())
    fn.handler(alarm("container_cpu"), Context())
    assert len(aws.sent) == 1
    assert sorted(r["status"] for r in aws.records()) == ["Success", "Suppressed"]
    suppressed = next(r for r in aws.records() if r["status"] == "Suppressed")
    assert "ssmCommandId" not in suppressed


def test_expired_cooldown_item_does_not_block(fn, aws):
    key = "cd#R-03#shch-app"
    aws.items[key] = {"pk": {"S": key}, "ttl": {"N": str(int(time.time()) - 5)}}
    fn.handler(alarm("container_cpu"), Context())
    assert len(aws.sent) == 1
    assert int(aws.items[key]["ttl"]["N"]) > time.time() + 290


def test_fails_closed_when_cooldown_cannot_be_checked(fn, aws):
    aws.put_error = RuntimeError("dynamodb down")
    with pytest.raises(RuntimeError):
        fn.handler(alarm("container_cpu"), Context())
    assert aws.sent == []


def test_send_failure_is_recorded_once_and_keeps_cooldown(fn, aws):
    aws.send_error = RuntimeError("InvalidInstanceId")
    fn.handler(alarm("container_cpu"), Context())
    (record,) = aws.records()
    assert record["status"] == "Failed" and "InvalidInstanceId" in record["error"]
    assert "cd#R-03#shch-app" in aws.items


def test_failed_command(fn, aws):
    aws.outcomes = [{"Status": "Failed", "StandardOutputContent": '{"result":"rejected","detail":"x"}'}]
    fn.handler(alarm("container_cpu"), Context())
    (record,) = aws.records()
    assert record["status"] == "Failed" and record["result"] == "rejected" and record["error"].startswith("Failed")


def test_waits_for_slow_commands(fn, aws):
    aws.outcomes = [NotYet(), {"Status": "Pending"}, {"Status": "InProgress"},
                    {"Status": "Success", "StandardOutputContent": '{"result":"noop"}'}]
    fn.handler(alarm("container_cpu"), Context())
    assert aws.records()[0]["result"] == "noop"


def test_poll_timeout_is_failed(fn, aws):
    aws.outcomes = [{"Status": "InProgress"}]
    fn.handler(alarm("container_cpu"), Context(seconds=15.2))
    assert aws.records()[0]["error"] == "timed out waiting for the command"


@pytest.mark.parametrize("event", [
    alarm("agent_silent"), alarm("container_cpu", "OK"), alarm("container_cpu", "INSUFFICIENT_DATA"),
    {"detail": {"alarmName": "other-container_cpu", "state": {"value": "ALARM"}}}, {},
])
def test_other_events_are_ignored(fn, aws, event):
    fn.handler(event, Context())
    assert aws.sent == [] and aws.items == {}


def test_disabled_rule_and_unpublished_rules(fn, aws):
    data = json.loads(aws.rules)
    data["rules"][2]["enabled"] = False
    aws.rules = json.dumps(data)
    fn.handler(alarm("container_cpu"), Context())
    aws.rules = "none"
    fn.handler(alarm("container_die"), Context())
    assert aws.sent == [] and aws.items == {}


def test_sweep_handles_alarms_still_in_alarm(fn, aws):
    aws.alarms = in_alarm("container_cpu", "ssh_auth_fail")
    fn.handler({"sweep": True}, Context())
    assert {r["detector"] for r in aws.records()} == {"container_cpu", "ssh_auth_fail"}
    assert all(r["trigger"] == "sweep" for r in aws.records())


def test_sweep_in_cooldown_writes_nothing(fn, aws):
    aws.alarms = in_alarm("container_cpu")
    fn.handler({"sweep": True}, Context())
    fn.handler({"sweep": True}, Context())
    assert len(aws.records()) == 1 and len(aws.sent) == 1


def test_sweep_never_repeats_alerts_and_costs_nothing_when_quiet(fn, aws):
    aws.alarms = in_alarm("sensitive_file_change")
    fn.handler({"sweep": True}, Context())
    aws.alarms = []
    aws.rules = "not json"
    fn.handler({"sweep": True}, Context())
    assert aws.sent == [] and aws.items == {}


def test_alert_uses_sns_when_configured(fn, aws, monkeypatch):
    fn.handler(alarm("sensitive_file_change"), Context())
    assert aws.published == []
    assert json.loads(aws.sent[0]["Parameters"]["paramsJson"][0]) == {"snsConfigured": False}
    aws.items.clear()
    monkeypatch.setenv("TOPIC_ARN", "arn:x")
    fn.handler(alarm("sensitive_file_change"), Context())
    assert len(aws.published) == 1
    assert json.loads(aws.sent[1]["Parameters"]["paramsJson"][0]) == {"snsConfigured": True}
