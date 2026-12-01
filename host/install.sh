#!/bin/bash
# Installs the files in this directory. Idempotent. Called by shch-install.
set -euo pipefail
commit=${1:?usage: install.sh COMMIT}
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || { echo "invalid commit" >&2; exit 2; }
src=$(cd "$(dirname "$0")" && pwd)

for tool in docker auditctl augenrules curl flock python3 iptables systemd-run; do
  command -v "$tool" >/dev/null || { echo "missing $tool; first boot did not finish" >&2; exit 1; }
done

install -d -m 0755 /etc/shch /var/log/shch
install -d -m 0700 /var/lib/shch
[[ -e /etc/shch/allowlist ]] || install -m 0644 /dev/null /etc/shch/allowlist

for log in docker-events actions; do
  [[ -e /var/log/shch/$log.jsonl ]] || install -m 0644 /dev/null "/var/log/shch/$log.jsonl"
done

# put SOURCE TARGET [MODE]: succeeds only when the target changed.
put() {
  cmp -s "$src/$1" "$2" && return 1
  # set -e is off inside conditions, so fail explicitly.
  install -D -m "${3:-0644}" "$src/$1" "$2" || exit 1
}

put shch-deploy /usr/local/sbin/shch-deploy 0755 || true
put shch_act.py /usr/local/sbin/shch-act 0755 || true
put shch-reset /usr/local/sbin/shch-reset 0755 || true
put logrotate /etc/logrotate.d/shch || true

# Audit rules load only on change (FR-14).
if put auditd.rules /etc/audit/rules.d/50-shch.rules 0640; then
  augenrules --load || { rm -f /etc/audit/rules.d/50-shch.rules; exit 1; }
fi

# Container watcher (FR-16).
restart=
put shch_watch.py /usr/local/lib/shch/shch_watch.py && restart=1
put shch-watch.service /etc/systemd/system/shch-watch.service && restart=1
if [[ $restart ]]; then
  systemctl daemon-reload
  systemctl enable shch-watch.service
  systemctl restart shch-watch.service
fi

# CloudWatch agent, pinned. The hash was recorded after verifying Amazon's
# signature (key 9376 16F3 450B 7D80 6CBD 9725 D581 6730 3B78 9C72).
agent_version=1.300074.0b1920
agent_sha256=58a89402e572c8ae3b0d1456b520d7f5a565dfeacab51e6ad35548298b984177
agent=/opt/aws/amazon-cloudwatch-agent
if [[ $(dpkg-query -W -f '${Version}' amazon-cloudwatch-agent 2>/dev/null) != "$agent_version-1" ]]; then
  deb=$(mktemp --suffix=.deb)
  curl -fsSL --proto '=https' --retry 3 --max-time 300 -o "$deb" \
    "https://amazoncloudwatch-agent.s3.amazonaws.com/ubuntu/amd64/$agent_version/amazon-cloudwatch-agent.deb"
  echo "$agent_sha256  $deb" | sha256sum --check --status || { echo "agent hash mismatch" >&2; rm -f "$deb"; exit 1; }
  DEBIAN_FRONTEND=noninteractive dpkg -i "$deb"
  rm -f "$deb" /etc/shch/cwagent.json
fi
if put cwagent.json /etc/shch/cwagent.json; then
  # On failure, forget the config so the next install tries again.
  "$agent/bin/amazon-cloudwatch-agent-ctl" -a fetch-config -m ec2 -s -c file:/etc/shch/cwagent.json ||
    { rm -f /etc/shch/cwagent.json; exit 1; }
fi

# Account for the SSH lab: no password, no keys.
id ops >/dev/null 2>&1 || useradd --create-home --shell /bin/bash ops

# Rewrite only on change, so a no-op install does not raise D-05 (EC-17).
if put sshd_config.d/10-shch.conf /etc/ssh/sshd_config.d/10-shch.conf; then
  install -d -m 0755 /run/sshd
  sshd -t || { rm -f /etc/ssh/sshd_config.d/10-shch.conf; exit 1; }
  systemctl try-reload-or-restart ssh.service
fi

echo "$commit" > /etc/shch/installed_commit
echo "installed $commit"
