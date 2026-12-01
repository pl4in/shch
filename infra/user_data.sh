#!/bin/bash
# First boot: install signed Ubuntu packages only. Everything else arrives
# through the shch-install SSM document.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends auditd docker.io
systemctl enable --now auditd docker
