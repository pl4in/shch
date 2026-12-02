"""Computes detection and remediation latency per simulation run (FR-29).

Reads sim/runs.csv and the ActionRecords in DynamoDB, writes bench/results.csv
and bench/results.json, and prints a summary.
Usage: python3 bench/measure.py [--records FILE]   (FILE: saved scan output)
"""

import csv
import json
import statistics
import subprocess
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULE = {"crashloop": "R-02", "cpuhog": "R-03", "ssh_bruteforce": "R-01", "unhealthy": "R-04", "sensitive_touch": "R-05"}
# The only real remediations; noop and suppressed records are ignored.
DONE = {"ok"}
LIMIT_SECONDS = 300


def seconds(text: str) -> float:
    return datetime.fromisoformat(text.replace("+0000", "+00:00")).timestamp()


def load_records(saved: str | None) -> list[dict]:
    if saved:
        raw = json.loads(Path(saved).read_text())
    else:
        raw = json.loads(subprocess.run(
            ["aws", "dynamodb", "scan", "--table-name", "shch-actions", "--output", "json"],
            check=True, capture_output=True, text=True).stdout)
    records = []
    for item in raw["Items"]:
        record = {key: next(iter(value.values())) for key, value in item.items()}
        if record["pk"].startswith("act#"):
            records.append(record)
    return sorted(records, key=lambda r: r["doneTs"])


def percentile(values: list[float], fraction: float) -> float:
    """Nearest-rank percentile; with few runs p95 is the slowest run."""
    ordered = sorted(values)
    return ordered[max(0, -(-int(fraction * 100) * len(ordered) // 100) - 1)]


def main() -> int:
    saved = sys.argv[sys.argv.index("--records") + 1] if "--records" in sys.argv else None
    records = load_records(saved)
    starts = list(csv.reader((ROOT / "sim/runs.csv").read_text().splitlines()))
    rows = []
    for index, (scenario, run, start_ms) in enumerate(starts):
        start = int(start_ms) / 1000
        # A run may only claim a fix that finished before the next run started.
        end = min((int(s[2]) / 1000 for s in starts[index + 1:]), default=float("inf"))
        match = next(
            (r for r in records
             if r["ruleId"] == RULE[scenario] and r["status"] == "Success"
             and r.get("result") in DONE and start <= seconds(r["doneTs"]) < end),
            None,
        )
        rows.append({
            "scenario": scenario, "run": int(run), "t_start": datetime.fromtimestamp(start).astimezone().isoformat(timespec="seconds"),
            "t_detect": round(seconds(match["alarmTs"]) - start, 1) if match else "",
            "t_remediate": round(seconds(match["doneTs"]) - start, 1) if match else "",
            "trigger": match["trigger"] if match else "missing",
        })

    with (ROOT / "bench/results.csv").open("w", newline="") as out:
        writer = csv.DictWriter(out, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

    summary = []
    print(f"{'scenario':16} runs  detect p50/p95   remediate p50/p95  max  ok")
    for scenario in RULE:
        done = [r for r in rows if r["scenario"] == scenario and r["t_remediate"] != ""]
        if not done:
            continue
        detect = [r["t_detect"] for r in done]
        fix = [r["t_remediate"] for r in done]
        missing = sum(r["scenario"] == scenario for r in rows) - len(done)
        entry = {
            "scenario": scenario, "runs": len(done), "missing": missing,
            "detectP50": statistics.median(detect), "detectP95": percentile(detect, 0.95),
            "remediateP50": statistics.median(fix), "remediateP95": percentile(fix, 0.95),
            "remediateMax": max(fix),
        }
        summary.append(entry)
        ok = "yes" if entry["remediateP95"] <= LIMIT_SECONDS and not missing and min(detect) >= 0 else "NO"
        print(f"{scenario:16} {len(done):4}  {entry['detectP50']:6.1f}/{entry['detectP95']:6.1f}"
              f"   {entry['remediateP50']:6.1f}/{entry['remediateP95']:6.1f}  {entry['remediateMax']:5.1f}  {ok}")
    (ROOT / "bench/results.json").write_text(json.dumps(summary, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
