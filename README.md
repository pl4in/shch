# SHCH: Self-Healing Container Host

[![CI](https://github.com/pl4in/shch/actions/workflows/ci.yml/badge.svg)](https://github.com/pl4in/shch/actions/workflows/ci.yml)
[![Status page](https://img.shields.io/badge/status-live-1f9d6b)](https://pl4in.github.io/shch/)

A single AWS host that detects attacks and failures from its own logs and fixes them automatically, usually within a minute or two.

SHCH runs a small containerised web app on a hardened EC2 instance with **no inbound ports**. Logs flow to CloudWatch, alarms detect five kinds of trouble, and a Lambda function responds with one tightly limited action on the host. Every change reaches the server through a CI pipeline that blocks secrets, insecure code, risky infrastructure and vulnerable images, and deploys **without stored cloud credentials**.

**Live status:** [pl4in.github.io/shch](https://pl4in.github.io/shch/)

## How it works

```mermaid
flowchart LR
  subgraph build [Build and deploy]
    A[Push to main] --> B[CI gates<br/>Gitleaks, Semgrep,<br/>Checkov, Trivy, tests]
    B --> C[Image in GHCR<br/>pinned by digest]
    C --> D[Deploy via OIDC<br/>smoke test, rollback]
  end
  subgraph heal [Detect and respond]
    E[EC2 host<br/>app + watcher + auditd] --> F[CloudWatch Logs]
    F --> G[5 detector alarms]
    G --> H[EventBridge<br/>+ 1-minute sweep]
    H --> I[Remediator Lambda<br/>rules, cooldown]
    I --> J[SSM: shch-act]
    J --> E
    I --> K[(DynamoDB<br/>action records)]
  end
  D -->|SSM| E
```

| Scenario | Detected when | Automatic response |
|---|---|---|
| SSH brute force | 5+ failed logins in 60 s | Ban the source IP for 15 minutes |
| Crash loop | 3+ crashes in 5 minutes | Isolate, stop and preserve the container as evidence |
| CPU hog | 3 samples above 80% of the CPU limit in 60 s | Halve the container's CPU limit |
| Unhealthy app | Health check failing | Restart the container |
| Sensitive file change | Write to `/etc/shadow`, sudoers or SSH config | Alert only |

Each action checks that the problem still exists before acting, so repeated or stale alarms are harmless. A per-rule cooldown, claimed with a single conditional DynamoDB write, stops duplicate actions; if the cooldown cannot be checked, nothing runs.

## Repository layout

```
app/        FastAPI app, Dockerfile and tests
infra/      Terraform for the whole stack, with mocked tests
host/       Scripts installed on the server: watcher, actions, deploy, reset
lambda/     Remediator function
rules/      Response rules and their schema
ci/         Scanner gates, deploy and status scripts, and their tests
sim/        Attack simulations for the benchmark
bench/      Latency measurement and results
site/       Status page
```

## Deploying your own

**Prerequisites:** an AWS account (the stack fits in free credits), Terraform 1.9+, AWS CLI v2 with the Session Manager plugin, and a GitHub fork of this repository.

1. **Point the code at your fork.** In `infra/variables.tf`, set `github_repository`, `github_repository_subject` (find the IDs with `gh api repos/OWNER/REPO --jq '"\(.owner.login)@\(.owner.id)/\(.name)@\(.id)"'`) and `app_image`.
2. **Create the stack.** Sign in with short-lived credentials, then apply:
   ```sh
   aws login --region ap-south-1
   echo 'alert_email = "you@example.com"' > infra/terraform.tfvars
   terraform -chdir=infra init
   terraform -chdir=infra apply
   ```
3. **Connect GitHub.** Store the two role ARNs as secrets, enable deployment and the status page, and set Pages to deploy from GitHub Actions:
   ```sh
   gh secret set AWS_DEPLOY_ROLE_ARN --body "$(terraform -chdir=infra output -raw deploy_role_arn)"
   gh secret set AWS_STATUS_ROLE_ARN --body "$(terraform -chdir=infra output -raw status_role_arn)"
   gh variable set DEPLOY_ENABLED --body true
   gh variable set STATUS_ENABLED --body true
   ```
4. **Deploy.** Push to `main`. CI publishes the image, and the deploy workflow installs the host scripts and starts the app.

Budget alerts are created before any other resource, and an AWS Budgets action stops the instance if usage passes $30.

## Running the simulations

Simulations target only this stack's own instance. The SSH scenario needs port 22 opened to your address:

```sh
terraform -chdir=infra apply -var "ssh_lab_cidr=$(curl -s https://checkip.amazonaws.com)/32"
sim/run_all.sh 5            # every scenario, 5 runs each
python3 bench/measure.py    # writes bench/results.csv and results.json
```

## Tearing down

Stop the workflows, wait a few minutes for any running status update to finish, publish a final archived snapshot, then destroy everything:

```sh
gh variable set STATUS_ENABLED --body false
gh variable set DEPLOY_ENABLED --body false
gh workflow run status.yml -f archive=true
terraform -chdir=infra destroy
```

## Development

```sh
pip install --require-hashes -r ci/requirements.txt
python -m pytest ci/tests                    # host scripts, Lambda, rules, status page
(cd app && pip install --require-hashes -r requirements-dev.txt && python -m pytest)
terraform -chdir=infra test                  # mocked AWS, no account needed
ci/scan.sh gitleaks                          # also: semgrep, checkov, trivy IMAGE_TAR
```

## License

[MIT](LICENSE)
