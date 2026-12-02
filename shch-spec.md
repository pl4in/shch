# SHCH: Self-Healing Container Host on AWS

**Author:** Project owner (see report cover page)  
**Date:** 2026-12-01  
**Status:** Draft  
**Course:** CSSF4017P PBL Assignment 2  
**Main track:** E (Unit V: virtualization and cloud security)  
**Secondary track:** A (Unit I: OS monitoring, hardening, recovery)  
**Spec version:** 0.8 (see Changelog)  

## Context

- Single EC2 instance (Ubuntu 24.04 LTS, t3.micro, 1 GiB RAM) running Docker with one application container.
- AWS account on the Free plan (credit-based, no card charge). Region default `ap-south-1`, set by Terraform variable.
- All infrastructure is Terraform. Applied manually by the operator from a laptop. CI does not hold IAM-write permissions.
- Terraform state stays on that laptop, with a private backup. It can hold sensitive values and MUST NOT be committed.
- Detection is log-driven: host logs go to CloudWatch Logs, metric filters raise alarms, EventBridge invokes a Lambda, the Lambda runs a remediation script on the host through SSM Run Command.
- Response policy (detector to action mapping) lives in `rules/rules.yaml`, validated in CI, deployed to SSM Parameter Store by the pipeline.
- Detectors (log patterns and alarm thresholds) live in Terraform. Changing a detector needs `terraform apply`. Changing a response does not.
- Attack simulations run only against the operator's own instance from the operator's own machine.
- Public artifact: a static, sanitized live status page on GitHub Pages, refreshed from AWS about every 5 minutes and archived at teardown. The instance itself has no public inbound ports.
- Submission: slides, report, and the status page as the deployment link.
- The GitHub repository is public (needed for Pages on a free plan and for unauthenticated image pulls). Workflow logs are therefore public too (NFR-7).
- App images live in GHCR as a public package, `ghcr.io/<owner>/shch-app`. The instance pulls without credentials.
- Host provisioning: `user_data` installs packages only. SSM document `shch-install` installs everything under `host/` from a pinned commit of the public repo.

## Architecture

```
GitHub (repo) --push--> Actions CI (gitleaks, semgrep, checkov, trivy)
      |                         |
      |                  main + CI green
      v                         v
 GitHub Pages <--export-- Actions deploy --OIDC--> AWS STS
 (status.json)                  |
                                +--SSM SendCommand (shch-install, shch-deploy)--> EC2 (docker, shch-watch, auditd, CW agent, shch-act)
                                +--PutParameter /shch/rules

EC2 --CW agent--> CloudWatch Logs (/shch/auth, /shch/audit, /shch/docker, /shch/actions, /shch/ssm-sessions)
CloudWatch Logs --metric filter--> Alarm shch-<detector> --EventBridge--> Lambda shch-remediator
EventBridge schedule (1 min) --sweep alarms still in ALARM--> Lambda shch-remediator
Lambda --reads--> SSM Param /shch/rules
Lambda --conditional write--> DynamoDB shch-actions (cooldown + action record)
Lambda --SendCommand shch-act--> EC2 --writes--> /var/log/shch/actions.jsonl --> CloudWatch
```

| Component | Tech | Runs on |
|---|---|---|
| App | Python 3.12, FastAPI, uvicorn | Docker container `shch-app` |
| Watcher | Python 3.12 systemd service `shch-watch` | EC2 host |
| Action script | Bash/Python `/usr/local/sbin/shch-act` | EC2 host |
| Deploy script | Bash `/usr/local/sbin/shch-deploy` | EC2 host |
| Image registry | GHCR public package `shch-app` | GitHub |
| Log shipper | CloudWatch agent | EC2 host |
| Auditing | auditd, SSM Session Manager logging, CloudTrail | EC2 host / account |
| Remediator | Python 3.12 Lambda `shch-remediator` | AWS Lambda |
| State | DynamoDB table `shch-actions` (on-demand) | AWS |
| IaC | Terraform, lock file committed | Operator laptop |
| CI/CD | GitHub Actions | GitHub |

### Repo layout

```
app/                FastAPI app, Dockerfile, tests/
ci/                 scan.sh, the scanner gates shared by CI and local runs
infra/              Terraform (vpc, ec2, iam, oidc, logs, detectors, lambda, dynamodb, budget, ssm documents)
host/               shch-watch, shch-act, shch-deploy, shch-reset, install.sh, auditd.rules, cwagent.json, sshd_config.d/
lambda/             remediator.py, tests/
rules/              rules.yaml, rules.schema.json
sim/                ssh_bruteforce.sh, crashloop.sh, cpuhog.sh, unhealthy.sh, sensitive_touch.sh, reset.sh
bench/              measure.py
.github/workflows/  ci.yml, deploy.yml, status.yml, oidc-denied-test.yml
```

## Functional Requirements

### Pipeline

- FR-1: CI MUST run Gitleaks on the full history of the checked-out ref on every push and pull request, and MUST fail on any finding.
- FR-2: CI MUST build the app image and run Trivy, and MUST fail on any CRITICAL or HIGH finding that has a fix available. On push to `main` only, after all checks pass, CI MUST push that same scanned image to GHCR tagged with the commit SHA.
- FR-3: CI MUST run Checkov on `infra/` and MUST fail on any unsuppressed finding. Each suppression MUST carry an inline justification comment. Suppressions are expected for checks that demand resources forbidden by NFR-4 (for example customer-managed KMS keys).
- FR-4: CI MUST run Semgrep with rulesets `p/python` and `p/dockerfile` on `app/` and MUST fail on any ERROR-severity finding.
- FR-5: All workflows MUST authenticate to AWS through GitHub OIDC. Static AWS access keys MUST NOT exist in the repo, GitHub secrets, or IAM. Each GitHub role trust policy MUST match `sub` exactly (no wildcards) to this repository's `refs/heads/main`, in GitHub's immutable format `repo:<owner>@<owner_id>/<name>@<repo_id>:ref:refs/heads/main`. CI needs no AWS access and has no role.
- FR-6: The deploy workflow MUST run only while repository variable `DEPLOY_ENABLED` is `true` (off when no stack exists). It MUST be triggered by `workflow_run` of CI and MUST proceed only when `conclusion == success`, `event == push`, `head_branch == main`, and `head_repository` equals this repository. It MUST check out `head_sha`. (With `workflow_run` the OIDC subject is always `main`, so the trust policy alone does not prevent deploying another branch's code.) It MUST:
  1. Resolve the image tag `head_sha` to a digest and read the running digest from `/shch/app/current_digest`.
  2. Run SSM document `shch-install` with `head_sha`, then `shch-deploy` with the new digest, which pulls by digest, starts the container, and smoke-tests `http://127.0.0.1:8080/healthz` on the host (HTTP 200 within 60 s).
  3. On success, write the old digest to `/shch/app/prev_digest`, then the new digest to `/shch/app/current_digest`.
  4. On failure, redeploy the digest still held in `/shch/app/current_digest`, leave both parameters unchanged, and mark the workflow failed. If the value is `none` (first deploy), it only fails.
- FR-7: CI MUST validate `rules/rules.yaml` against `rules/rules.schema.json`. The deploy workflow MUST publish the validated file to SSM parameter `/shch/rules` as JSON.

### Host and container hardening

- FR-8: The app container MUST run with: `--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges --memory 256m --cpus 0.5 --pids-limit 100 --restart unless-stopped --log-driver json-file --log-opt max-size=10m --log-opt max-file=3 -p 127.0.0.1:8080:8080`, on user-defined bridge network `shch-net`. The Dockerfile MUST define `HEALTHCHECK --interval=10s --timeout=3s --retries=3` against `/healthz`, using Python rather than curl.
- FR-9: The instance MUST enforce IMDSv2 (`http_tokens = required`) with `http_put_response_hop_limit = 1`, and MUST use an encrypted EBS root volume (AWS-managed key).
- FR-10: The security group MUST have zero inbound rules by default. When Terraform variable `ssh_lab_cidr` is set, it MUST add exactly one inbound rule: TCP 22 from that single `/32`. During SSH simulations this is the **attack source** IP. Operator access never uses SSH (FR-12).
- FR-11: When sshd is enabled, `/etc/ssh/sshd_config.d/10-shch.conf` MUST set `PasswordAuthentication no`, `PermitRootLogin no`, `MaxAuthTries 3`, `AllowUsers ops`, `LogLevel VERBOSE`.
- FR-12: Interactive access MUST go through SSM Session Manager. The instance profile MUST contain only `AmazonSSMManagedInstanceCore` and a scoped policy for log writes to `/shch/*` (CloudWatch agent and session logging).
- FR-13: Session Manager preferences MUST enable CloudWatch logging to log group `/shch/ssm-sessions`.
- FR-14: auditd MUST watch writes and attribute changes on `/etc/shadow`, `/etc/sudoers`, `/etc/sudoers.d/`, and `/etc/ssh/sshd_config.d/`, all tagged with key `shch_sensitive`.

### Logging and detection

- FR-15: The CloudWatch agent MUST be a pinned version whose SHA-256 is checked at install, recorded after verifying Amazon's signature. It MUST ship `/var/log/auth.log` to `/shch/auth`, `/var/log/audit/audit.log` to `/shch/audit`, `/var/log/shch/docker-events.jsonl` to `/shch/docker`, and `/var/log/shch/actions.jsonl` to `/shch/actions`. Every log group MUST have 7-day retention.
- FR-16: `shch-watch` MUST emit one JSON line per Docker event of types `die`, `restart`, `health_status` for container `shch-app` (other containers are ignored, so a helper container exiting is not a crash), one `cpu` sample every 15 s, and one `heartbeat` every 60 s, using the schema in Data Models (`ContainerEvent`).
  - While a container stays unhealthy it MUST re-emit `health_status`/`unhealthy` every 30 s, because Docker reports only the transition.
  - While `/run/shch/maintenance` exists and is under 300 s old, it MUST emit `die_planned` instead of `die`. `shch-deploy` and `shch-reset` MUST create that file before touching the container and remove it at least 10 s after.
- FR-17: Terraform MUST create one metric filter and one alarm per detector D-01 to D-05 (table in Data Models). Alarm names MUST follow `shch-<detector>`.
- FR-18: An EventBridge rule MUST route CloudWatch alarm state changes to `ALARM` for exactly the five detector alarms (D-01 to D-05) to Lambda `shch-remediator`. The Lambda MUST log and ignore any other alarm name.

### Remediation

- FR-19: The Lambda MUST look up the rule for the alarm's detector in `/shch/rules`, perform the cooldown check, call SSM SendCommand with document `shch-act` against the instance ID given in its environment (set by Terraform), poll `GetCommandInvocation` until a terminal state or 120 s, and write an `ActionRecord` to DynamoDB with the final command status. A poll timeout is recorded as `Failed`. Lambda timeout MUST be 180 s.
- FR-20: The Lambda MUST suppress a rule while an unexpired cooldown item exists for `(ruleId, target)`. The check MUST be one DynamoDB conditional write with `ttl = now + cooldownSec` and condition `attribute_not_exists(pk) OR #ttl <= :now`. Correctness MUST NOT depend on DynamoDB TTL deletion, which can lag by days and serves only as cleanup.
- FR-21: `shch-act` MUST accept only the actions `ban_ip`, `restart_container`, `throttle_container`, `quarantine_container`, `alert_only`. Any other value MUST exit non-zero and log a rejection record. The SSM document MUST NOT use `allowedValues` for `action` (the script is the enforcement and logging point). It MUST pass all parameters with `interpolationType: ENV_VAR`, never by substitution into shell text, and MUST apply an `allowedPattern` to `target`, `ruleId`, and `actionId`.
- FR-22: `ban_ip` MUST add an `iptables` DROP rule for each source IP with at least `threshold` failures in the last `windowSec` seconds and after the last reset in `auth.log`, and MUST remove it after `banSec` seconds using a transient systemd timer. A failure is a line containing `Invalid user` or `not allowed because not listed in AllowUsers`, the same lines D-01 matches. It MUST skip loopback, RFC 1918 addresses, and any address listed in `/etc/shch/allowlist`, and MUST NOT add a duplicate rule. `windowSec` MUST exceed worst-case detection delay (NFR-1), so the default is 600. `banSec` MUST be at least `windowSec`, or old failures would renew an expired ban.
- FR-23: `quarantine_container` MUST act only if at least `threshold` `die` events occurred in the last `windowSec` seconds and after the last reset. It MUST set `--restart no`, disconnect the container from all networks, stop it, write `/var/lib/shch/quarantine/<ts>/state.json` with `"quarantined": true`, and rename it to `<name>-quarantined-<ts>`. It MUST NOT remove the container. It MUST then verify that no original network remains and the container is stopped, and report an error otherwise. (Docker cannot add a label to an existing container, so the name and state file are the marker.)
- FR-24: `quarantine_container` MUST save `docker inspect` output, `docker logs`, and a `docker export` tarball to `/var/lib/shch/quarantine/<ts>/`, with a `SHA256SUMS` manifest.
- FR-25: `throttle_container` MUST set the container CPU limit to `params.cpus` using `docker update`, only if the latest CPU sample (at most 45 s old) is above 80 and the limit is not already at or below that value. `restart_container` MUST run `docker restart` with a 10 s stop timeout, only if the container is currently unhealthy.
- FR-26: Every `shch-act` invocation MUST append one `ActionLogLine` (Data Models) to `/var/log/shch/actions.jsonl`. When a precondition in FR-22, FR-23 or FR-25 is not met, the result MUST be `noop` with exit code 0. This makes repeated calls safe while an alarm is still clearing.
- FR-27: For `alert_only`, the Lambda SHOULD publish to an SNS topic with an email subscription. It MAY be log-only if SNS is not configured. The Lambda passes `snsConfigured` in `paramsJson`, and `shch-act` logs `detail = "sns_not_configured"` when false.
- FR-35: An EventBridge schedule MUST invoke the Lambda every 60 s in sweep mode. The sweep MUST run the FR-19 and FR-20 flow for each D-01 to D-05 alarm currently in `ALARM`, because state-change events do not repeat while an alarm stays in `ALARM`. It MUST skip `alert_only` rules, so one event does not notify twice. A sweep suppressed by cooldown MUST NOT write an ActionRecord. Records MUST carry `trigger` = `event` or `sweep`.
- FR-36: The SSM documents `shch-install` (parameter `commit`, pattern `^[0-9a-f]{40}$`) and `shch-deploy` (parameter `digest`, pattern `^sha256:[0-9a-f]{64}$`) MUST hard-code the repository and image names at `terraform apply`. `shch-install` MUST fetch the repo archive for that exact commit over HTTPS and run `host/install.sh`, which MUST be idempotent.
- FR-37: The app MUST install a `SIGUSR1` handler that sets an in-memory flag making `/healthz` return 503 until the process restarts. It adds no endpoint and needs no writable filesystem.

### Evidence, sharing, teardown

- FR-28: `sim/` MUST contain one script per scenario (SSH brute force, crash loop, CPU hog, unhealthy container, sensitive-file touch). Each MUST run against the operator's own instance only and MUST write `t_start` (UTC epoch ms) to `sim/runs.csv`.
  - `ssh_bruteforce.sh` MUST use nonexistent usernames, since password authentication is off (FR-11).
  - `crashloop.sh` MUST send SIGKILL to the container's PID from the host, through `systemd-run` (AppArmor refuses signals into a container from SSM's confined shell). `docker kill` counts as a manual stop and prevents the restart policy from acting. It MUST wait for the container to be running again between kills.
  - `unhealthy.sh` MUST send SIGUSR1 to that PID the same way (FR-37).
  - `reset.sh` MUST run before each run: call SSM document `shch-reset` (remove SHCH bans, recreate `shch-app` from the current digest at 0.5 CPU, record the reset time), delete the scenario's cooldown item, and wait until the scenario's alarm is `OK`. Other alarms may still be on: action preconditions make them harmless.
- FR-29: `bench/measure.py` MUST compute, per run, `t_detect` (`alarmTs`) and `t_remediate` (`doneTs`) minus `t_start`, both from the first ActionRecord with `result` `ok` (or `alert_only`) for that scenario after `t_start`, and output a CSV. `describe-alarms` MUST NOT be used as the source because it holds only the latest state change.
- FR-30: A scheduled workflow (`status.yml`, every 5 min, also runnable by hand, only while repository variable `STATUS_ENABLED` is `true`, deploying through the `github-pages` environment) MUST read DynamoDB, alarm states and metrics through a read-only OIDC role, sanitize them, and publish `status.json` and a static `index.html` to GitHub Pages. The page MUST:
  - Show container health and last heartbeat, the five detector states, 24 h of container CPU, recent actions with latency, and the benchmark results.
  - Show the age of the data and mark it stale after 20 min, so old data is never presented as live. GitHub may delay scheduled runs.
  - Be read-only, with no control that triggers an attack or action.
  - Support `state = archived`, published by hand before `terraform destroy` and kept afterwards.
- FR-38: Terraform MUST create metric filters for the `heartbeat` event (value `appHealthy`) and for `cpu` events (value `cpuPctOfLimit`), used by the status page and dashboard.
- FR-31: All taggable AWS resources MUST carry tag `Project=shch`. `terraform destroy` MUST remove every resource, including log groups, the DynamoDB table, and SSM parameters. Terraform MUST therefore create every SSM parameter (initial value `none`, `ignore_changes = [value]` for those the pipeline updates) and the log group `/aws/lambda/shch-remediator`.
- FR-32: Terraform MUST create an AWS Budget alert (zero-spend or $1 threshold) before any billable resource, enforced with `depends_on` from the EC2 instance.
- FR-33: Each detector alarm with an ATT&CK mapping MUST carry it as resource tag `Attack`: D-01 `T1110.001`, D-05 `T1098 T1548.003` (account manipulation, sudoers abuse).
- FR-34: Terraform SHOULD create a CloudWatch dashboard showing alarm states, action count per rule, and container CPU.

## Non-Functional Requirements

- NFR-1 (latency): For each scenario, p95 of `t_remediate - t_start` MUST be at most 300 s over 5 runs (with 5 runs, p95 is the slowest run).
- NFR-2 (attack surface): `aws ec2 describe-security-groups` on the instance SG MUST show zero ingress rules in the default configuration.
- NFR-3 (credentials): Gitleaks MUST report zero findings on the full history of `main`. Deliberate-failure branches (AC-1) MUST never be merged and MUST be deleted after evidence capture. Terraform MUST create zero IAM users. One operator IAM user MAY be created by hand, with no access keys, used only through `aws login` short-lived credentials and deleted after teardown. It SHOULD have MFA.
- NFR-4 (cost): The stack MUST NOT create NAT gateways, customer-managed KMS keys, load balancers, VPC interface endpoints, or RDS instances. Total credit usage MUST stay under $25. The stack SHOULD run for 30 days or less in total. Development sessions SHOULD destroy it afterwards, and the final run SHOULD stay up until marking.
- NFR-5 (memory): Steady-state host memory use MUST be at most 700 MiB (`free -m`, 10 min average).
- NFR-6 (disk): Root volume usage MUST stay below 60% during all simulations.
- NFR-7 (disclosure): The published `status.json` and `index.html` MUST NOT contain AWS account IDs, instance IDs, ARNs, or full IP addresses. CI MUST regex-check for `\b\d{12}\b`, `\bi-[0-9a-f]{8,17}\b`, `arn:aws`, and IPv4 patterns. Workflows MUST mask role ARNs, the account ID, and the instance ID in logs (`::add-mask::` or GitHub secrets).
- NFR-8 (least privilege): No project role may use `Resource: "*"` except for actions without resource-level scoping here: `ssm:GetCommandInvocation` (Lambda, deploy), `cloudwatch:DescribeAlarms` (status), `cloudwatch:GetMetricData` (status), and `logs:DescribeLogGroups` (instance). AWS-managed `AmazonSSMManagedInstanceCore` is exempt. The deploy role MUST allow only: `ssm:SendCommand` on documents `shch-install` and `shch-deploy` and on instances tagged `Project=shch` (never `AWS-RunShellScript`), `ssm:GetCommandInvocation`, `ssm:GetParameter` on `/shch/*`, and `ssm:PutParameter` on `/shch/rules`, `/shch/app/current_digest`, `/shch/app/prev_digest`.
- NFR-9 (reproducibility): A fresh `terraform apply` followed by a `main` push MUST produce a working stack with no console steps, in under 20 minutes. Excluded one-time setup: GitHub secrets, enabling Pages, making the GHCR package public, confirming the SNS email, and importing the Session Manager document (EC-16).
- NFR-10 (supply chain): Every third-party GitHub Action MUST be pinned to a full commit SHA. The Docker base image and all scanner images MUST be pinned by digest, and Python dependencies by hash. Newly adopted dependency versions SHOULD be at least 14 days old unless they fix a vulnerability.

## Acceptance Criteria

### AC-1: Secret blocked in CI (FR-1)
- Given a throwaway branch (no pull request, never merged) with a randomly generated fake AWS key ID committed in `app/config.py`. Only the key ID is used, because GitHub push protection blocks a key ID and secret pair before CI can run. AWS's documented `EXAMPLE` key is allowlisted by Gitleaks and MUST NOT be used
- When the CI workflow runs
- Then the Gitleaks job fails and the workflow status is failed

### AC-2: Vulnerable image blocked (FR-2)
- Given an app image built on a base image with a known fixable HIGH CVE
- When the CI workflow runs
- Then the Trivy step fails and lists the CVE ID and fixed version

### AC-3: Insecure Terraform blocked (FR-3)
- Given a change that opens the security group to `0.0.0.0/0` on port 22
- When the CI workflow runs
- Then the Checkov step fails and names the violated check

### AC-4: Keyless deploy (FR-5, FR-6)
- Given the deploy workflow runs on `main` after CI success
- When it authenticates to AWS
- Then the CloudTrail `AssumeRoleWithWebIdentity` event shows the repository and `refs/heads/main` as subject, and no access-key secret exists in the repository settings

### AC-5: Deploy from a non-main branch denied (FR-5)
- Given `oidc-denied-test.yml` is dispatched from branch `test-branch`
- When it requests the deploy role
- Then STS denies the request. In addition, a successful CI run on a non-`main` branch starts no deploy job (FR-6 guards)

### AC-6: Rollback on failed smoke test (FR-6)
- Given a new image whose `/healthz` returns 500
- When the deploy workflow reaches the smoke test
- Then the previous digest is redeployed, `/healthz` returns 200, and the workflow is marked failed

### AC-7: Container hardening applied (FR-8)
- Given the app container is running
- When `docker inspect shch-app` is run
- Then `User` is `10001:10001`, `ReadonlyRootfs` is true, `CapDrop` contains `ALL`, `Memory` is 268435456, and `NanoCpus` is 500000000

### AC-8: No inbound exposure (FR-9, FR-10, FR-12)
- Given the default Terraform configuration is applied
- When the operator scans the public IP with Nmap on ports 1-65535
- Then all ports are reported filtered, and an SSM session to the instance still opens

### AC-9: Session audit (FR-13)
- Given an operator opens an SSM session and runs `whoami`
- When the session ends
- Then log group `/shch/ssm-sessions` contains a stream for that session including the command text

### AC-10: Logs shipped (FR-14, FR-15)
- Given the instance has been up for 5 minutes
- When the operator edits `/etc/sudoers.d/test` with sudo
- Then an event with `key="shch_sensitive"` appears in `/shch/audit` within 60 s

### AC-11: SSH brute force banned (FR-17, FR-18, FR-19, FR-22)
- Given `ssh_lab_cidr` is set to the attack source IP (for example the operator's laptop on a phone hotspot), which is not allowlisted, and the operator watches through SSM
- When 10 SSH logins with nonexistent usernames arrive from that IP within 60 s
- Then alarm `shch-ssh_auth_fail` fires, an `iptables` DROP rule for that IP exists within 300 s, and an ActionRecord with `status = Success` is written

### AC-12: Crash loop quarantined (FR-16, FR-19, FR-23, FR-24)
- Given the PID of `shch-app` is killed from the host 3 times within 300 s, restarting between kills
- When alarm `shch-container_die` fires
- Then the container has no network attachments, is stopped, is named `shch-app-quarantined-<ts>`, `state.json` records it as quarantined, and `/var/lib/shch/quarantine/<ts>/SHA256SUMS` exists

### AC-13: CPU hog throttled (FR-16, FR-25)
- Given a stress process inside `shch-app` drives `cpuPctOfLimit` above 80 for 60 s
- When alarm `shch-container_cpu` fires
- Then `docker inspect` shows `NanoCpus` of 250000000 and the ActionRecord status is `Success`

### AC-14: Unhealthy container restarted (FR-16, FR-25, FR-37)
- Given the app health check is made to fail with `sim/unhealthy.sh`
- When alarm `shch-container_unhealthy` fires
- Then `docker ps` shows `shch-app` with a new start time and a healthy status within 300 s

### AC-15: Cooldown suppresses duplicates (FR-20)
- Given rule R-03 fired 30 s ago with `cooldownSec = 300`
- When alarm `shch-container_cpu` is forced from `OK` to `ALARM` with `aws cloudwatch set-alarm-state`
- Then the Lambda writes an ActionRecord with `status = Suppressed` and sends no SSM command

### AC-16: Allowlisted IP never banned (FR-22)
- Given `ssh_lab_cidr` is set to the operator IP and that IP is in `/etc/shch/allowlist`
- When 10 SSH logins with nonexistent usernames arrive from the operator IP
- Then no DROP rule is created and `actions.jsonl` contains a `skipped_allowlist` line

### AC-17: Unknown action rejected (FR-21)
- Given SSM document `shch-act` is invoked with `action = rm_rf`
- When the script validates arguments
- Then it exits non-zero and logs a rejection line

### AC-18: Status page sanitized (FR-30, NFR-7)
- Given the status workflow has run
- When `status.json` is scanned with the NFR-7 regexes
- Then there are zero matches

### AC-32: Status page is live and honest about age (FR-30, FR-38)
- Given the stack is running and the status workflow has run
- When a container CPU change or alarm occurs and the workflow runs again
- Then the page shows the new value, and when no run has happened for 20 min it is marked stale

### AC-19: Clean teardown (FR-31)
- Given `terraform destroy` has completed
- When the operator queries Resource Groups Tagging API for `Project=shch`
- Then no live resources are returned (recently deleted ones may be listed for a while, so each listed ARN is confirmed gone or `terminated`), and `aws logs describe-log-groups` is empty for prefixes `/shch` and `/aws/lambda/shch-`

### AC-20: Static analysis blocks insecure code (FR-4)
- Given a change to `app/` that builds a shell command from request input
- When the CI workflow runs
- Then the Semgrep step fails with an ERROR-severity finding

### AC-21: sshd hardening applied (FR-11)
- Given `ssh_lab_cidr` is set and sshd is running
- When the operator runs `sshd -T` on the host
- Then `passwordauthentication no`, `permitrootlogin no`, `maxauthtries 3`, `allowusers ops`, and `loglevel VERBOSE` are all reported

### AC-22: Every action is logged and alert_only notifies (FR-26, FR-27)
- Given any `shch-act` invocation, including a rejected one
- When it finishes
- Then `actions.jsonl` has exactly one new line with matching `actionId`, and for `alert_only` an SNS message is delivered or the line has `detail = "sns_not_configured"`

### AC-23: Simulations produce measurable runs (FR-28, FR-29)
- Given each scenario script has been run 5 times by `sim/run_all.sh`
- When `bench/measure.py` is executed
- Then the output CSV has 5 rows for each of the five scenarios with `t_start`, `t_detect`, `t_remediate` populated and no negative latencies

### AC-24: Budget exists before compute (FR-32)
- Given a fresh Terraform apply
- When the operator lists AWS Budgets and compares CloudTrail events (`CreateBudget` in `us-east-1`, `RunInstances` in the stack region)
- Then the budget alert exists and `CreateBudget` is earlier than `RunInstances`

### AC-25: ATT&CK tags present (FR-33)
- Given the stack is deployed
- When the operator lists tags on alarms `shch-ssh_auth_fail` and `shch-sensitive_file_change`
- Then tag `Attack` is `T1110.001` and `T1098 T1548.003` respectively

### AC-26: Dashboard present (FR-34, stretch)
- Given the stack is deployed
- When the operator opens the CloudWatch console
- Then a dashboard with alarm states, action count per rule, and container CPU exists

### AC-27: Expired cooldown does not block (FR-20)
- Given a cooldown item whose `ttl` is in the past but which DynamoDB has not deleted
- When the alarm for that rule fires
- Then the Lambda sends the SSM command and overwrites the item

### AC-28: Persistent alarm handled again (FR-35)
- Given an alarm stays in `ALARM` after its rule's cooldown expires
- When the next sweep runs
- Then one `shch-act` invocation is made with `trigger = sweep`, and its result is `noop` if the condition is already remediated

### AC-29: Deploys do not trigger quarantine (FR-16)
- Given three deploys, one with a rollback, run within 300 s
- When `shch-watch` reports the container stops
- Then they are logged as `die_planned` and alarm `shch-container_die` stays `OK`

### AC-30: Parameters cannot inject shell (FR-21)
- Given `shch-act` is invoked with `paramsJson` containing `'; touch /tmp/pwned; '`
- When the command finishes
- Then `/tmp/pwned` does not exist and the line is logged as `rejected`

### AC-31: Host install is pinned (FR-36)
- Given the deploy workflow has run for commit X
- When the operator compares `/etc/shch/installed_commit` with X
- Then they are equal, and invoking `shch-install` with `main` instead of a 40-hex SHA is refused by SSM

## Edge Cases

- EC-1: The operator's IP changes during a brute-force test and is no longer allowlisted. `ban_ip` MUST NOT lock out SSM access (SSM does not depend on the banned path). The ban expires after `banSec`.
- EC-2: The SSM agent is offline when the Lambda runs. SendCommand returns an error. The Lambda MUST write an ActionRecord with `status = Failed` and `error`, and MUST NOT retry more than once per invocation. The cooldown is kept, so a sweep tries again only after it expires.
- EC-3: The CloudWatch agent stops. No logs arrive and no detector alarms fire. A heartbeat alarm `shch-agent_silent` SHOULD fire when `/shch/docker` has zero `heartbeat` events for 5 min (`treat_missing_data = breaching`). It notifies SNS directly and is not routed to the Lambda (FR-18). It counts `heartbeat`, so a quarantined app does not trip it.
- EC-4: The Docker daemon is down. `shch-watch` MUST log a `daemon_unreachable` line and retry every 10 s. It MUST NOT crash.
- EC-5: Restart loop crosses the quarantine threshold. If R-04 keeps restarting a container that becomes unhealthy again, each restart emits `die`, and D-02 triggers quarantine once 3 land in 300 s. This escalation is intended. A container that recovers is not restarted again (FR-25 precondition).
- EC-6: The container remains CPU-pegged after throttling, so the alarm stays in `ALARM`. Sweeps call `throttle_container` at most once per cooldown and it returns `noop`. No further automatic action is taken (escalation is out of scope, OS-6).
- EC-7: Quarantine disables the only app container, so the app is down until the next deploy or `shch-reset`. Accepted behavior. The status page shows the `quarantine_container` action.
- EC-8: Duplicate EventBridge deliveries for one alarm. The conditional cooldown write makes the second delivery a `Suppressed` record.
- EC-9: DynamoDB write fails. The Lambda MUST fail closed: no SSM command is sent when the cooldown check cannot be performed.
- EC-10: Trivy database fetch fails in CI. The Trivy step MUST fail, not skip.
- EC-11: Deploy role trust misconfigured. STS returns AccessDenied and the workflow fails before any SSM call.
- EC-12: Docker logs fill the disk. The `json-file` limit (FR-8) and 7-day log retention bound it. NFR-6 is verified after every simulation.
- EC-13: Free plan credits run out mid-project. The account closes (per plan terms). The operator MUST export all evidence (CSV, screenshots, logs) before 80% of credits are used.
- EC-14: SSM session logging captures a typed secret. Operators MUST NOT type real secrets in sessions. Only dummy data is used.
- EC-15: A rule in `rules.yaml` references an unknown detector or action. CI schema validation fails and nothing is published to `/shch/rules`.
- EC-16: Session Manager preferences are the account-wide document `SSM-SessionManagerRunShell`. If it already exists, Terraform cannot create it and the operator MUST `terraform import` it first.
- EC-17: `shch-install` changes a file in `/etc/ssh/sshd_config.d/` and D-05 fires. Accepted: the response is `alert_only`. Loading the audit rules themselves does not fire D-05, because `CONFIG_CHANGE` records are excluded.
- EC-18: Key-based guessing against the valid user `ops` is not detected by D-01. Accepted limitation, as no password path exists.

## API Contracts

### App (container `shch-app`, port 8080, reachable only from the host)

```ts
// GET /healthz
interface HealthResponse { status: "ok"; version: string; uptimeSec: number }
// 200 on success. 503 { status: "degraded" } when the self-check fails or after SIGUSR1 (FR-37).

// GET /version
interface VersionResponse { version: string; commit: string }
// 200 on success.

// Any other path: 404 { detail: "Not Found" }
```

### Alarm event delivered to Lambda (EventBridge)

```ts
interface AlarmEvent {
  source: "aws.cloudwatch";
  "detail-type": "CloudWatch Alarm State Change";
  detail: {
    alarmName: string;            // "shch-<detector>"
    state: { value: "ALARM" | "OK" | "INSUFFICIENT_DATA"; timestamp: string };
  };
}
```

### SSM document `shch-act` (Command, schema 2.2)

```ts
interface ShchActParams {
  action: "ban_ip" | "restart_container" | "throttle_container"
        | "quarantine_container" | "alert_only";
  target: string;        // container name or "host"
  paramsJson: string;    // JSON string, rule params; validated per action, unknown keys rejected
  ruleId: string;
  actionId: string;
}
```

### Response policy file `rules/rules.yaml`

```ts
interface RulesFile { version: 1; rules: Rule[] }
interface Rule {
  id: string;                 // "R-01"
  detector: "ssh_auth_fail" | "container_die" | "container_cpu"
          | "container_unhealthy" | "sensitive_file_change";
  action: ShchActParams["action"];
  target: string;
  params: Record<string, number | string>;
  cooldownSec: number;        // 30 to 3600
  enabled: boolean;
}
```

```yaml
version: 1
rules:
  - {id: R-01, detector: ssh_auth_fail, action: ban_ip, target: host,
     params: {threshold: 5, windowSec: 600, banSec: 900}, cooldownSec: 300, enabled: true}
  - {id: R-02, detector: container_die, action: quarantine_container, target: shch-app,
     params: {threshold: 3, windowSec: 600}, cooldownSec: 900, enabled: true}
  - {id: R-03, detector: container_cpu, action: throttle_container, target: shch-app,
     params: {cpus: 0.25}, cooldownSec: 300, enabled: true}
  - {id: R-04, detector: container_unhealthy, action: restart_container, target: shch-app,
     params: {}, cooldownSec: 60, enabled: true}
  - {id: R-05, detector: sensitive_file_change, action: alert_only, target: host,
     params: {}, cooldownSec: 60, enabled: true}
```

### Public status export

```ts
// GET https://<user>.github.io/<repo>/status.json  (static file)
interface StatusFile {
  state: "live" | "archived";
  generatedAt: string;            // ISO 8601 UTC
  health: { appHealthy: boolean | null; lastHeartbeat: string | null };
  detectors: { name: string; state: "OK" | "ALARM" | "INSUFFICIENT_DATA" }[];
  cpu24h: { ts: string; pctOfLimit: number }[];   // 5 min averages
  last24h: { ruleId: string; action: string; count: number; suppressed: number }[];
  recent: {
    ts: string; ruleId: string; action: string;
    status: "Success" | "Failed" | "Suppressed";
    target: string;               // container name or "host"; IPs masked as a.b.x.x
    latencySec: number;
  }[];                            // max 50 entries
  results: {                      // from bench/measure.py, empty until step 6
    scenario: string; runs: number;
    detectP50: number; detectP95: number; remediateP50: number; remediateP95: number;
  }[];
}
```

## Data Models

### DynamoDB table `shch-actions` (on-demand, TTL on `ttl`)

| Field | Type | Constraints |
|---|---|---|
| pk | string | Partition key. `act#<ulid>` for actions, `cd#<ruleId>#<target>` for cooldown items |
| ts | string | ISO 8601 UTC, ActionRecord only |
| ruleId | string | Matches `R-\d+` |
| detector | string | One of D-01 to D-05 names |
| action | string | One of the five allowed actions |
| target | string | Container name or `host` |
| instanceId | string | Never exported publicly |
| ssmCommandId | string | Absent when `status = Suppressed` |
| status | string | `Success`, `Failed`, `Suppressed` |
| error | string | Present only when `Failed` |
| trigger | string | `event` or `sweep` |
| result | string | `shch-act` result, absent if unknown |
| alarmTs | string | Alarm state timestamp (event) or `StateUpdatedTimestamp` (sweep), used for `t_detect` |
| doneTs | string | Completion time, used for `t_remediate` |
| ttl | number | Epoch seconds. Cooldown items: now + `cooldownSec`, compared explicitly per FR-20. Action records: now + 30 days |

### Detectors (Terraform)

| Detector | Log group | Filter pattern | Alarm condition | ATT&CK |
|---|---|---|---|---|
| D-01 `ssh_auth_fail` | /shch/auth | `?"Invalid user" ?"not allowed because not listed in AllowUsers"` | Sum >= 5 in 60 s | T1110.001 |
| D-02 `container_die` | /shch/docker | `{ $.event = "die" }` | Sum >= 3 in 300 s | n/a |
| D-03 `container_cpu` | /shch/docker | `{ $.event = "cpu" && $.cpuPctOfLimit > 80 }` | Sum >= 3 in 60 s | n/a |
| D-04 `container_unhealthy` | /shch/docker | `{ $.event = "health_status" && $.status = "unhealthy" }` | Sum >= 1 in 60 s | n/a |
| D-05 `sensitive_file_change` | /shch/audit | `"key=\"shch_sensitive\"" -"type=CONFIG_CHANGE"` | Sum >= 1 in 60 s | T1098, T1548.003 |

Metric filters publish 0 when no event matches, so alarms clear promptly. All alarms: 1 evaluation period, 1 datapoint, `treat_missing_data = notBreaching` (except `agent_silent`, EC-3).

### ContainerEvent (JSON line in `docker-events.jsonl`)

| Field | Type | Constraints |
|---|---|---|
| ts | string | ISO 8601 UTC |
| event | string | `die`, `die_planned`, `restart`, `health_status`, `cpu`, `heartbeat`, `daemon_unreachable` |
| container | string | Container name. Absent for `heartbeat` and `daemon_unreachable` |
| exitCode | number | `die` and `die_planned` only |
| status | string | `health_status` only: `healthy` or `unhealthy` |
| appHealthy | number | `heartbeat` only: 1 when `shch-app` is running and healthy, otherwise 0 |
| cpuPctOfLimit | number | `cpu` only, 0 to 100+ (container CPU % divided by its `--cpus` limit) |

### ActionLogLine (JSON line in `actions.jsonl`)

| Field | Type | Constraints |
|---|---|---|
| ts | string | ISO 8601 UTC |
| actionId | string | Matches DynamoDB `pk` suffix |
| ruleId | string | Matches `R-\d+`, or the rejected value |
| action | string | Allowed action or rejected value |
| target | string | Container name, IP, or `host` |
| result | string | `ok`, `noop`, `error`, `rejected`, `skipped_allowlist` |
| detail | string | Max 500 chars, no secrets |

### SSM Parameter Store

| Name | Type | Content |
|---|---|---|
| /shch/rules | String | JSON of `RulesFile` |
| /shch/app/current_digest | String | `sha256:...` of the last image that passed the smoke test, or `none`. Rollback target |
| /shch/app/prev_digest | String | Digest that `current_digest` replaced. Manual rollback only |
| /shch/instance_id | String | Instance ID, written by Terraform, read by the deploy workflow |

### IAM roles

| Role | Trusted by | Allowed |
|---|---|---|
| shch-instance | ec2.amazonaws.com | SSM core, log writes to `/shch/*` (agent and session logs), logs:DescribeLogGroups |
| shch-lambda | lambda.amazonaws.com | ssm:GetParameter `/shch/rules`, ssm:SendCommand on `shch-act` + tagged instance, ssm:GetCommandInvocation, cloudwatch:DescribeAlarms, logs:CreateLogStream/PutLogEvents on its own log group, dynamodb:PutItem/UpdateItem on table, SNS publish on topic |
| shch-gha-deploy | OIDC, repo, `refs/heads/main` | Per NFR-8 |
| shch-gha-status | OIDC, repo, `refs/heads/main` | dynamodb:Scan/Query on `shch-actions`, cloudwatch:DescribeAlarms, cloudwatch:GetMetricData |

## Out of Scope

- OS-1: Kubernetes, ECS, or multi-instance and autoscaling. One instance only, to stay inside the credit budget.
- OS-2: Public HTTPS app, load balancer, or WAF. Cost and attack surface. The public artifact is the static status page.
- OS-3: Falco, eBPF runtime security. 1 GiB RAM is too tight with the other agents.
- OS-4: Terraform apply from CI. It would give the pipeline IAM-write rights. Documented as a deliberate limitation.
- OS-5: GuardDuty, Security Hub, Inspector, and other paid detection services.
- OS-6: Automatic escalation after a failed remediation (for example throttle then quarantine).
- OS-7: ML-based anomaly detection. Rules only.
- OS-8: Testing against any system other than the operator's own instance, including third-party IPs and college networks.
- OS-9: Application business logic. The app has two endpoints only.

## Build Order

1. `app/` plus Dockerfile plus `ci.yml` (FR-1 to FR-4, FR-37). Prove AC-1 to AC-3, AC-20 with deliberate failures (AC-3 uses a throwaway Terraform file, as `infra/` is built in step 2). Confirm the GHCR package is public.
2. `infra/` base: budget, VPC, SG, EC2, instance profile, Session Manager logging (FR-9 to FR-13, FR-32). Prove AC-8, AC-9, AC-24.
3. OIDC provider, deploy role, SSM parameters and documents, `deploy.yml` with smoke test and rollback (FR-5 to FR-8, FR-36). Prove AC-4 to AC-7, AC-21 (the sshd config arrives through `shch-install`), AC-31.
4. Host agents: auditd rules, CloudWatch agent, `shch-watch` (FR-14 to FR-16). Prove AC-10.
5. Detectors, EventBridge, Lambda, DynamoDB, `shch-act` (FR-17 to FR-27, FR-33 to FR-35, FR-38). Prove AC-11 to AC-17, AC-22, AC-25 to AC-30.
6. `sim/`, `reset.sh` and `bench/` runs, 5 per scenario, alternating scenarios (FR-28, FR-29, NFR-1). Prove AC-23.
7. `status.yml` and GitHub Pages (FR-30). Prove AC-18, AC-32.
8. Capture all evidence, then `terraform destroy` (FR-31). Prove AC-19.

Stretch (SHOULD/MAY): FR-27 SNS delivery and EC-3 heartbeat alarm, both created only when `notify_email` is set.

## Evidence Plan

| Scenario | Artifact to capture | Report section |
|---|---|---|
| CI gate failures and passes | Actions run screenshots, before/after | 6 Testing and Results |
| Zero inbound + Nmap | SG JSON, Nmap output | 6 |
| SSM session log | CloudWatch stream screenshot | 5 Implementation |
| Each simulation | sim log, alarm history, ActionRecord, host state before/after | 6 |
| Latency table | `bench/measure.py` CSV, p50/p95 | 6 |
| Quarantine evidence | `SHA256SUMS`, `state.json`, `docker inspect` | 6 |
| Status page | Pages URL, `status.json` | Appendix (deployment link) |
| Teardown | Tag API empty result | 6 |
| Threat table | STRIDE rows per component | 4 Design and Methodology |

## Changelog

### 0.8 (2026-12-02)

- 5 runs per scenario to fit the deadline; scenarios alternate and reset only their own alarm.

### 0.7 (2026-12-02)

- From the first AWS run: zero-valued metric datapoints, throttle checks current load, signals through `systemd-run`, bans respect resets and outlast their window.

### 0.6 (2026-12-02)

- ActionRecord `result`, ActionLogLine `ruleId`, quarantine verification, dashboard moved to step 5, Lambda alarm access scoped.

### 0.5 (2026-12-02)

- FR-16 limited to `shch-app`; FR-15 pins the CloudWatch agent; NFR-3 makes operator MFA a SHOULD.

### 0.4 (2026-12-02)

- Live status page: 5 min refresh, health, detector states, CPU, results, staleness, archive mode (FR-30, FR-38, AC-32).
- Immutable OIDC subject; removed the unused CI role; deploy and status switches.
- NFR-3 allows one hand-made operator user without access keys.

### 0.3 (2026-12-01)

- Added Terraform state location, `ci/`, dependency pinning and cooldown.
- Clarified FR-1 (checked-out ref), AC-1 (key ID only) and AC-3 (throwaway file in step 1).

### 0.2 (2026-12-01)

- Decided: GHCR public images, host install through `shch-install`, public repository, exact digest bookkeeping.
- Fixed contradictions: quarantine marker, SSH lab source IP, SSH detector patterns, cooldown condition, Lambda permissions, crash-loop method, stretch items required by acceptance criteria.
- Fixed reliability: 60 s sweep, idempotent action preconditions, planned-stop marking, repeated unhealthy events, 600 s action windows, D-03 threshold, D-05 boot noise, heartbeat, reset between runs.
- Tightened security: document-scoped deploy role, `workflow_run` guards, no shell interpolation, masked workflow logs, corrected ATT&CK mapping.
- Added FR-35 to FR-37, AC-26 to AC-31, EC-16 to EC-18. R-04 cooldown changed from 120 s to 60 s so EC-5 can occur.
