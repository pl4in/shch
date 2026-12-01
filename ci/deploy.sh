#!/usr/bin/env bash
# Deploys one commit (FR-6). Needs AWS credentials for the deploy role.
# Env: HEAD_SHA, IMAGE (no tag), DIGEST (of IMAGE:HEAD_SHA), RULES_JSON (file).
set -euo pipefail
: "${HEAD_SHA:?}" "${IMAGE:?}" "${DIGEST:?}" "${RULES_JSON:?}"
[[ "$HEAD_SHA" =~ ^[0-9a-f]{40}$ ]] || { echo "bad HEAD_SHA" >&2; exit 2; }
[[ "$DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "bad DIGEST" >&2; exit 2; }
poll_seconds=${POLL_SECONDS:-5}
poll_limit=${POLL_LIMIT:-150}

get_param() { aws ssm get-parameter --name "$1" --query Parameter.Value --output text; }
put_param() { aws ssm put-parameter --name "$1" --value "$2" --type String --overwrite >/dev/null; }

# run DOCUMENT KEY=VALUE: sends a document and waits. Fails unless it succeeds.
run() {
  local id status=Pending i
  id=$(aws ssm send-command --document-name "$1" --instance-ids "$instance" \
    --parameters "$2" --query Command.CommandId --output text) || return 1
  for ((i = 0; i < poll_limit; i++)); do
    sleep "$poll_seconds"
    # The invocation can take a moment to exist after send-command returns.
    status=$(aws ssm get-command-invocation --command-id "$id" --instance-id "$instance" \
      --query Status --output text 2>/dev/null) || status=Pending
    case "$status" in
      Pending | InProgress | Delayed) ;;
      *) break ;;
    esac
  done
  echo "$1: $status"
  aws ssm get-command-invocation --command-id "$id" --instance-id "$instance" \
    --query '[StandardOutputContent,StandardErrorContent]' --output text || true
  [[ "$status" == Success ]]
}

instance=$(get_param /shch/instance_id)
echo "::add-mask::$instance"
current=$(get_param /shch/app/current_digest)
echo "running: $current"
echo "new:     $DIGEST"

if run shch-install "commit=$HEAD_SHA" && run shch-deploy "digest=$DIGEST"; then
  # The same digest again must not erase the previous one.
  [[ "$current" == "$DIGEST" ]] || put_param /shch/app/prev_digest "$current"
  put_param /shch/app/current_digest "$DIGEST"
  put_param /shch/rules "$(cat "$RULES_JSON")"
  echo "deployed $DIGEST"
  exit 0
fi

if [[ "$current" == none ]]; then
  echo "::error::Deploy failed and there is no previous image to roll back to"
else
  echo "::warning::Deploy failed, rolling back to $current"
  run shch-deploy "digest=$current" || echo "::error::Rollback failed"
fi
exit 1
