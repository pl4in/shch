# shellcheck shell=bash
# Shared helpers for the simulations. Needs AWS credentials (aws login) and
# runs only against this project's own instance (FR-28, OS-8).
set -euo pipefail
export AWS_REGION=${AWS_REGION:-ap-south-1} AWS_PAGER=""
SIM_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
RUNS_CSV=${RUNS_CSV:-$SIM_DIR/runs.csv}

instance() { aws ssm get-parameter --name /shch/instance_id --query Parameter.Value --output text; }

# host COMMAND...: runs shell commands on the instance and prints their output.
host() {
  local id status params i
  params=$(python3 -I -c 'import json,sys; print(json.dumps({"commands": sys.argv[1:]}))' "$@")
  id=$(aws ssm send-command --document-name AWS-RunShellScript --instance-ids "$(instance)" \
    --parameters "$params" --query Command.CommandId --output text)
  for ((i = 0; i < 150; i++)); do
    status=$(aws ssm get-command-invocation --command-id "$id" --instance-id "$(instance)" \
      --query Status --output text 2>/dev/null) || status=Pending
    case "$status" in Pending | InProgress | Delayed) sleep 1 ;; *) break ;; esac
  done
  aws ssm get-command-invocation --command-id "$id" --instance-id "$(instance)" \
    --query StandardOutputContent --output text
  [[ "$status" == Success ]]
}

# run_document NAME KEY=VALUE: runs an SSM document and waits for it.
run_document() {
  local id
  id=$(aws ssm send-command --document-name "$1" --instance-ids "$(instance)" \
    --parameters "$2" --query Command.CommandId --output text)
  aws ssm wait command-executed --command-id "$id" --instance-id "$(instance)" 2>/dev/null || true
  [[ $(aws ssm get-command-invocation --command-id "$id" --instance-id "$(instance)" \
    --query Status --output text) == Success ]]
}

now_ms() { date +%s%3N; }

record_start() { echo "$1,$2,$3" >>"$RUNS_CSV"; }
