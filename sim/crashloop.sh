#!/usr/bin/env bash
# Kills the app 3 times, letting it restart between kills (AC-12). Signals go
# through systemd-run because AppArmor refuses them from SSM's shell.
# shellcheck source=sim/lib.sh disable=SC2016  # expanded on the host, not here
source "$(dirname "$0")/lib.sh"
record_start crashloop "${1:?usage: crashloop.sh RUN}" "$(now_ms)"
host 'for i in 1 2 3; do
  systemd-run --quiet --wait --collect kill -9 $(docker inspect -f "{{.State.Pid}}" shch-app)
  # Waits for the restart policy to bring it back before the next kill.
  for j in $(seq 30); do
    sleep 1
    [ "$(docker inspect -f "{{.State.Running}}" shch-app)" = true ] && break
  done
  sleep 3
done' >/dev/null
