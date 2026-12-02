"""Builds the public status file (FR-30).

Reads alarms, metrics and ActionRecords with the AWS CLI, keeps only public
fields, and refuses to write anything that looks like an account ID, instance
ID, ARN or IP address (NFR-7). Usage: status.py OUT_DIR [--archive]
"""

import json
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DETECTORS = ["ssh_auth_fail", "container_die", "container_cpu", "container_unhealthy", "sensitive_file_change"]
FORBIDDEN = [
    re.compile(r"\b\d{12}\b"),
    re.compile(r"\bi-[0-9a-f]{8,17}\b"),
    re.compile(r"arn:aws"),
    re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"),
]


def aws(*args: str) -> dict:
    output = subprocess.run(["aws", *args, "--output", "json"], check=True, capture_output=True, text=True)
    return json.loads(output.stdout)


def iso(value: str | datetime) -> str:
    if isinstance(value, str):
        value = datetime.fromisoformat(value.replace("+0000", "+00:00"))
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def metrics(now: datetime) -> tuple[list[dict], dict]:
    start = now - timedelta(hours=24)
    queries = [
        {"Id": "cpu", "MetricStat": {"Metric": {"Namespace": "SHCH", "MetricName": "cpu_pct_of_limit"},
                                     "Period": 300, "Stat": "Average"}},
        {"Id": "health", "MetricStat": {"Metric": {"Namespace": "SHCH", "MetricName": "app_healthy"},
                                        "Period": 60, "Stat": "Minimum"}},
    ]
    result = aws("cloudwatch", "get-metric-data", "--metric-data-queries", json.dumps(queries),
                 "--start-time", iso(start), "--end-time", iso(now))
    series = {r["Id"]: list(zip(r["Timestamps"], r["Values"])) for r in result["MetricDataResults"]}
    cpu = sorted({"ts": iso(t), "pctOfLimit": round(v, 1)} for t, v in series.get("cpu", []))
    cpu = sorted(cpu, key=lambda p: p["ts"])
    health = max(series.get("health", []), default=None)
    return cpu, {
        "appHealthy": None if health is None else health[1] >= 1,
        "lastHeartbeat": None if health is None else iso(health[0]),
    }


def records(now: datetime) -> tuple[list[dict], list[dict]]:
    items = aws("dynamodb", "scan", "--table-name", "shch-actions",
                "--filter-expression", "begins_with(pk, :a)",
                "--expression-attribute-values", json.dumps({":a": {"S": "act#"}}))["Items"]
    rows = sorted(({k: next(iter(v.values())) for k, v in i.items()} for i in items), key=lambda r: r["ts"], reverse=True)
    recent = [
        {
            "ts": iso(r["ts"]), "ruleId": r["ruleId"], "detector": r["detector"], "action": r["action"],
            "status": r["status"], "result": r.get("result", ""), "trigger": r["trigger"],
            "target": r["target"] if r["target"] in ("host", "shch-app") else "masked",
            "latencySec": round(datetime.fromisoformat(r["doneTs"]).timestamp()
                                - datetime.fromisoformat(r["alarmTs"].replace("+0000", "+00:00")).timestamp(), 1),
        }
        for r in rows[:50]
    ]
    day = (now - timedelta(hours=24)).isoformat()
    counts: dict[tuple[str, str], dict] = {}
    for r in rows:
        if r["ts"] < day:
            continue
        entry = counts.setdefault((r["ruleId"], r["action"]), {"ruleId": r["ruleId"], "action": r["action"], "count": 0, "suppressed": 0})
        entry["suppressed" if r["status"] == "Suppressed" else "count"] += 1
    return recent, sorted(counts.values(), key=lambda e: e["ruleId"])


def main() -> int:
    out = Path(sys.argv[1])
    now = datetime.now(timezone.utc)
    alarms = aws("cloudwatch", "describe-alarms", "--alarm-names", *[f"shch-{d}" for d in DETECTORS])["MetricAlarms"]
    states = {a["AlarmName"].removeprefix("shch-"): a for a in alarms}
    cpu, health = metrics(now)
    recent, last24h = records(now)
    results_file = ROOT / "bench/results.json"
    status = {
        "state": "archived" if "--archive" in sys.argv else "live",
        "generatedAt": iso(now),
        "health": health,
        "detectors": [
            {"name": d, "state": states[d]["StateValue"] if d in states else "INSUFFICIENT_DATA",
             "since": iso(states[d]["StateUpdatedTimestamp"]) if d in states else None}
            for d in DETECTORS
        ],
        "cpu24h": cpu,
        "last24h": last24h,
        "recent": recent,
        "results": json.loads(results_file.read_text()) if results_file.exists() else [],
    }
    text = json.dumps(status, indent=1)
    for pattern in FORBIDDEN:
        if pattern.search(text):
            print(f"refusing to publish: matched {pattern.pattern}", file=sys.stderr)
            return 1
    out.mkdir(parents=True, exist_ok=True)
    (out / "status.json").write_text(text + "\n")
    print(f"{len(recent)} actions, {len(cpu)} cpu points, state {status['state']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
