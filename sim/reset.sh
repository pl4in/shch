#!/usr/bin/env bash
# Prepares one run: resets the host, clears one rule's cooldown, and waits
# until that rule's alarm is OK so the run produces a fresh alarm (FR-28).
# Usage: reset.sh RULE_ID DETECTOR
# shellcheck source=sim/lib.sh
source "$(dirname "$0")/lib.sh"
rule=${1:?usage: reset.sh RULE_ID DETECTOR} detector=${2:?}

digest=$(aws ssm get-parameter --name /shch/app/current_digest --query Parameter.Value --output text)
run_document shch-reset "digest=$digest" || { echo "shch-reset failed" >&2; exit 1; }
target=$([[ $rule == R-01 || $rule == R-05 ]] && echo host || echo shch-app)
aws dynamodb delete-item --table-name shch-actions --key "{\"pk\":{\"S\":\"cd#$rule#$target\"}}"

for ((i = 0; i < 120; i++)); do
  state=$(aws cloudwatch describe-alarms --alarm-names "shch-$detector" --query 'MetricAlarms[0].StateValue' --output text)
  [[ $state == OK ]] && exit 0
  sleep 5
done
echo "alarm shch-$detector did not return to OK" >&2
exit 1
