"""shch-remediator: turns a CloudWatch alarm into one action on the host.

Invoked by EventBridge when an alarm enters ALARM, and every minute as a sweep
of alarms that are still in ALARM (FR-19, FR-20, FR-35).
"""

import json
import os
import secrets
import time
from datetime import datetime, timezone

import boto3

DETECTORS = ("ssh_auth_fail", "container_die", "container_cpu", "container_unhealthy", "sensitive_file_change")
PREFIX = "shch-"
DOCUMENT = "shch-act"
RECORD_DAYS = 30
POLL_LIMIT_SECONDS = 120
# Kept back to write the record before the function times out.
RESERVE_SECONDS = 15
RUNNING = ("Pending", "InProgress", "Delayed", "Cancelling")

ssm = boto3.client("ssm")
dynamodb = boto3.client("dynamodb")
cloudwatch = boto3.client("cloudwatch")
sns = boto3.client("sns")


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def ulid() -> str:
    alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    value = (int(time.time() * 1000) << 80) | secrets.randbits(80)
    return "".join(alphabet[(value >> shift) & 31] for shift in range(125, -1, -5))


def load_rules() -> list[dict]:
    text = ssm.get_parameter(Name="/shch/rules")["Parameter"]["Value"]
    return [] if text == "none" else json.loads(text)["rules"]


def claim_cooldown(rule: dict) -> bool:
    """One conditional write. TTL deletion is only cleanup (FR-20)."""
    now = int(time.time())
    try:
        dynamodb.put_item(
            TableName=os.environ["TABLE"],
            Item={
                "pk": {"S": f"cd#{rule['id']}#{rule['target']}"},
                "ttl": {"N": str(now + rule["cooldownSec"])},
            },
            ConditionExpression="attribute_not_exists(pk) OR #ttl <= :now",
            ExpressionAttributeNames={"#ttl": "ttl"},
            ExpressionAttributeValues={":now": {"N": str(now)}},
        )
        return True
    except dynamodb.exceptions.ConditionalCheckFailedException:
        return False


def write_record(action_id: str, rule: dict, status: str, trigger: str, alarm_ts: str, **extra: str) -> None:
    record = {
        "pk": f"act#{action_id}",
        "ts": now_iso(),
        "ruleId": rule["id"],
        "detector": rule["detector"],
        "action": rule["action"],
        "target": rule["target"],
        "instanceId": os.environ["INSTANCE_ID"],
        "status": status,
        "trigger": trigger,
        "alarmTs": alarm_ts,
        "doneTs": now_iso(),
        **{key: value for key, value in extra.items() if value},
    }
    item = {key: {"S": value} for key, value in record.items()}
    item["ttl"] = {"N": str(int(time.time()) + RECORD_DAYS * 86400)}
    dynamodb.put_item(TableName=os.environ["TABLE"], Item=item)
    print(json.dumps({key: value for key, value in record.items() if key != "instanceId"}))


def run_action(rule: dict, action_id: str, deadline: float) -> dict[str, str]:
    """Sends the command and waits. Returns status, ssmCommandId, error, result."""
    params = dict(rule["params"])
    if rule["action"] == "alert_only":
        params["snsConfigured"] = bool(os.environ.get("TOPIC_ARN"))
    instance = os.environ["INSTANCE_ID"]
    try:
        command = ssm.send_command(
            DocumentName=DOCUMENT,
            InstanceIds=[instance],
            Parameters={
                "action": [rule["action"]],
                "target": [rule["target"]],
                "paramsJson": [json.dumps(params)],
                "ruleId": [rule["id"]],
                "actionId": [action_id],
            },
        )["Command"]["CommandId"]
    except Exception as error:
        # No retry here: the cooldown stays and a later sweep tries again (EC-2).
        return {"status": "Failed", "error": f"{type(error).__name__}: {error}"[:300]}

    while time.monotonic() < deadline:
        time.sleep(1)
        try:
            outcome = ssm.get_command_invocation(CommandId=command, InstanceId=instance)
        except ssm.exceptions.InvocationDoesNotExist:
            continue
        if outcome["Status"] in RUNNING:
            continue
        try:
            result = json.loads(outcome.get("StandardOutputContent", ""))["result"]
        except (ValueError, KeyError, TypeError):
            result = ""
        if outcome["Status"] == "Success":
            return {"status": "Success", "ssmCommandId": command, "result": result}
        error = f"{outcome['Status']}: {outcome.get('StandardOutputContent') or outcome.get('StandardErrorContent', '')}"
        return {"status": "Failed", "ssmCommandId": command, "result": result, "error": error[:300]}
    return {"status": "Failed", "ssmCommandId": command, "error": "timed out waiting for the command"}


def notify(rule: dict, alarm_ts: str) -> None:
    topic = os.environ.get("TOPIC_ARN")
    if rule["action"] != "alert_only" or not topic:
        return
    try:
        sns.publish(TopicArn=topic, Subject=f"SHCH alert: {rule['detector']}",
                    Message=f"Detector {rule['detector']} ({rule['id']}) fired at {alarm_ts}.")
    except Exception as error:
        print(json.dumps({"notify_failed": type(error).__name__}))


def remediate(detector: str, alarm_ts: str, trigger: str, rules: list[dict], deadline: float) -> None:
    rule = next((r for r in rules if r["detector"] == detector and r["enabled"]), None)
    if not rule:
        print(json.dumps({"ignored": detector, "reason": "no enabled rule"}))
        return
    if trigger == "sweep" and rule["action"] == "alert_only":
        return  # one event must not notify twice
    action_id = ulid()
    # Any error other than "already claimed" propagates, so nothing is sent
    # when the cooldown cannot be checked (EC-9).
    if not claim_cooldown(rule):
        if trigger == "event":
            write_record(action_id, rule, "Suppressed", trigger, alarm_ts)
        return
    outcome = run_action(rule, action_id, deadline)
    write_record(action_id, rule, outcome.pop("status"), trigger, alarm_ts, **outcome)
    notify(rule, alarm_ts)


def detector_of(alarm_name: str) -> str | None:
    name = alarm_name.removeprefix(PREFIX)
    return name if alarm_name.startswith(PREFIX) and name in DETECTORS else None


def handler(event: dict, context) -> None:
    finish = time.monotonic() + context.get_remaining_time_in_millis() / 1000 - RESERVE_SECONDS

    def deadline() -> float:
        return min(finish, time.monotonic() + POLL_LIMIT_SECONDS)

    if event.get("sweep"):
        alarms = cloudwatch.describe_alarms(
            AlarmNames=[PREFIX + name for name in DETECTORS], StateValue="ALARM"
        )["MetricAlarms"]
        if not alarms:
            return
        rules = load_rules()
        for alarm in alarms:
            if time.monotonic() >= finish:
                return
            detector = detector_of(alarm["AlarmName"])
            if detector:
                remediate(detector, alarm["StateUpdatedTimestamp"].isoformat(), "sweep", rules, deadline())
        return

    detail = event.get("detail", {})
    detector = detector_of(detail.get("alarmName", ""))
    if not detector or detail.get("state", {}).get("value") != "ALARM":
        print(json.dumps({"ignored": detail.get("alarmName", "")[:80]}))
        return
    remediate(detector, detail["state"]["timestamp"], "event", load_rules(), deadline())
