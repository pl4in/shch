#!/usr/bin/env bash
# Exchanges the job's GitHub OIDC token for short-lived AWS credentials (FR-5).
# Env: ROLE_ARN, plus the variables GitHub sets when id-token: write is granted.
set -euo pipefail
: "${ROLE_ARN:?}" "${ACTIONS_ID_TOKEN_REQUEST_URL:?}" "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:?}"
token=$(curl -fsSL -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
  "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=sts.amazonaws.com" | jq -er .value)
echo "::add-mask::$token"
read -r key secret session < <(aws sts assume-role-with-web-identity \
  --role-arn "$ROLE_ARN" --role-session-name "shch-${GITHUB_RUN_ID:?}" \
  --duration-seconds 1800 --web-identity-token "$token" \
  --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' --output text)
[[ -n "${session:-}" ]] || { echo "AWS refused the role request" >&2; exit 1; }
for value in "$key" "$secret" "$session"; do echo "::add-mask::$value"; done
{
  echo "AWS_ACCESS_KEY_ID=$key"
  echo "AWS_SECRET_ACCESS_KEY=$secret"
  echo "AWS_SESSION_TOKEN=$session"
} >>"${GITHUB_ENV:?}"
echo "assumed deploy role"
