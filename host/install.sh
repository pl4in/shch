#!/bin/bash
# Installs the files in this directory. Idempotent. Called by shch-install.
set -euo pipefail
commit=${1:?usage: install.sh COMMIT}
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || { echo "invalid commit" >&2; exit 2; }
src=$(cd "$(dirname "$0")" && pwd)

for tool in docker auditctl curl flock; do
  command -v "$tool" >/dev/null || { echo "missing $tool; first boot did not finish" >&2; exit 1; }
done

install -d -m 0755 /etc/shch /var/log/shch
install -d -m 0700 /var/lib/shch
[[ -e /etc/shch/allowlist ]] || install -m 0644 /dev/null /etc/shch/allowlist

install -m 0755 "$src/shch-deploy" /usr/local/sbin/shch-deploy

# Account for the SSH lab: no password, no keys.
id ops >/dev/null 2>&1 || useradd --create-home --shell /bin/bash ops

# Rewrite only on change, so a no-op install does not raise D-05 (EC-17).
conf=/etc/ssh/sshd_config.d/10-shch.conf
if ! cmp -s "$src/sshd_config.d/10-shch.conf" "$conf"; then
  install -m 0644 "$src/sshd_config.d/10-shch.conf" "$conf"
  install -d -m 0755 /run/sshd
  sshd -t
  systemctl try-reload-or-restart ssh.service
fi

echo "$commit" > /etc/shch/installed_commit
echo "installed $commit"
