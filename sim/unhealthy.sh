#!/usr/bin/env bash
# Makes /healthz fail until the app restarts (AC-14, FR-37).
# shellcheck source=sim/lib.sh disable=SC2016  # expanded on the host, not here
source "$(dirname "$0")/lib.sh"
record_start unhealthy "${1:?usage: unhealthy.sh RUN}" "$(now_ms)"
host 'systemd-run --quiet --wait --collect kill -USR1 $(docker inspect -f "{{.State.Pid}}" shch-app)' >/dev/null
