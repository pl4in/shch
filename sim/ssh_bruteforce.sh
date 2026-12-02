#!/usr/bin/env bash
# 10 SSH logins with usernames that do not exist (AC-11). Run it from the
# address in Terraform's ssh_lab_cidr. No real key or password is offered.
# shellcheck source=sim/lib.sh
source "$(dirname "$0")/lib.sh"
target=$(aws ec2 describe-instances --instance-ids "$(instance)" --query 'Reservations[0].Instances[0].PublicIpAddress' --output text)
record_start ssh_bruteforce "${1:?usage: ssh_bruteforce.sh RUN}" "$(now_ms)"
for i in $(seq 1 10); do
  timeout 8 ssh -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityFile=/dev/null \
    -o IdentityAgent=none -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=QUIET -o ConnectTimeout=5 "shch-sim-$i@$target" true || true
done
