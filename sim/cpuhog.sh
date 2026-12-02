#!/usr/bin/env bash
# Pegs the app's CPU for 4 minutes (AC-13). The next reset recreates the
# container, which ends the load.
# shellcheck source=sim/lib.sh disable=SC2016  # expanded on the host, not here
source "$(dirname "$0")/lib.sh"
record_start cpuhog "${1:?usage: cpuhog.sh RUN}" "$(now_ms)"
host 'docker exec -d shch-app /opt/venv/bin/python -c "import time
t = time.time()
while time.time() - t < 240: pass"' >/dev/null
