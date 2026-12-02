#!/usr/bin/env bash
# Runs every scenario RUNS times, alternating scenarios so each alarm has time
# to clear while the others run, and waits for each remediation.
# shellcheck source=sim/lib.sh
source "$(dirname "$0")/lib.sh"
runs=${1:-5}
scenarios=(
  "crashloop R-02 container_die"
  "cpuhog R-03 container_cpu"
  "ssh_bruteforce R-01 ssh_auth_fail"
  "unhealthy R-04 container_unhealthy"
  "sensitive_touch R-05 sensitive_file_change"
)
for ((run = 1; run <= runs; run++)); do
  for entry in "${scenarios[@]}"; do
    read -r name rule detector <<<"$entry"
    echo "$(date -u +%T) $name run $run: reset"
    "$SIM_DIR/reset.sh" "$rule" "$detector"
    started=$(date +%s)
    "$SIM_DIR/$name.sh" "$run"
    # Waits for the remediation, so runs never overlap.
    for ((i = 0; i < 100; i++)); do
      found=$(aws dynamodb scan --table-name shch-actions \
        --filter-expression 'ruleId = :r AND #s = :ok AND #ts >= :t' \
        --expression-attribute-names '{"#s":"status","#ts":"ts"}' \
        --expression-attribute-values "{\":r\":{\"S\":\"$rule\"},\":ok\":{\"S\":\"Success\"},\":t\":{\"S\":\"$(date -u -d "@$started" +%FT%T)\"}}" \
        --query Count --output text)
      [[ $found != 0 ]] && break
      sleep 5
    done
    echo "$(date -u +%T) $name run $run: $([[ $found != 0 ]] && echo remediated || echo 'NO REMEDIATION within 500 s')"
  done
done
