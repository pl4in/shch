#!/usr/bin/env bash
# Changes a sudoers drop-in with harmless content (AC-10, AC-22).
# shellcheck source=sim/lib.sh disable=SC2016  # expanded on the host, not here
source "$(dirname "$0")/lib.sh"
record_start sensitive_touch "${1:?usage: sensitive_touch.sh RUN}" "$(now_ms)"
host 'echo "# shch simulation $(date +%s)" > /etc/sudoers.d/shch-sim && chmod 0440 /etc/sudoers.d/shch-sim' >/dev/null
