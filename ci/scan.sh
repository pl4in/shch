#!/usr/bin/env bash
# Runs one CI gate. Used by GitHub Actions and locally, so both behave the same.
# Scanners run from official images pinned by digest, with a read-only mount and
# no credentials. Only Semgrep (rules) and Trivy (vulnerability DB) get a network.
set -euo pipefail

GITLEAKS=ghcr.io/gitleaks/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f # v8.30.1
TRIVY=ghcr.io/aquasecurity/trivy@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb # 0.76.2
SEMGREP=docker.io/semgrep/semgrep@sha256:529ee8a277ec8adc5b534d7c74eea0a47e9de21d62852b6ba7ac6ba9566845c3 # 1.180.0
CHECKOV=docker.io/bridgecrew/checkov@sha256:8e63f217cb084f1c1a067326a9cf6e37d54bdc82e5822210d50ca4e2f647dd93 # 3.3.26

root=${SCAN_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}
run=(docker run --rm --security-opt no-new-privileges --cap-drop ALL --cap-add DAC_READ_SEARCH)

case "${1:-}" in
  gitleaks) # FR-1: full history of the checked-out ref only, so one bad branch cannot fail others
    "${run[@]}" --network none -v "$root:/repo:ro" "$GITLEAKS" \
      git --no-banner --redact --verbose --log-opts=HEAD /repo
    ;;
  semgrep) # FR-4: ERROR-severity findings fail
    "${run[@]}" -e HOME=/tmp -v "$root/app:/src:ro" -w /src "$SEMGREP" \
      semgrep scan --config p/python --config p/dockerfile \
      --severity ERROR --error --metrics off --disable-version-check --no-git-ignore .
    ;;
  checkov) # FR-3: any unsuppressed finding fails, every suppression needs a reason
    if grep -rnE --include='*.tf' 'checkov:skip=' "$root/infra" | grep -vE 'checkov:skip=[A-Z0-9_]+:[[:space:]]*[^[:space:]]'; then
      echo "Checkov suppression without a justification" >&2
      exit 1
    fi
    "${run[@]}" --network none -e HOME=/tmp -v "$root/infra:/infra:ro" "$CHECKOV" \
      -d /infra --framework terraform --compact --quiet --skip-download
    ;;
  trivy) # FR-2: fixable HIGH/CRITICAL fails. $2 is a `docker save` tarball.
    tarball=$(realpath "${2:?usage: scan.sh trivy IMAGE_TAR}")
    "${run[@]}" -v "$tarball:/image.tar:ro" "$TRIVY" image --input /image.tar \
      --scanners vuln --ignore-unfixed --severity HIGH,CRITICAL \
      --exit-code 1 --no-progress --skip-version-check
    ;;
  *)
    echo "usage: $0 gitleaks|semgrep|checkov|trivy IMAGE_TAR" >&2
    exit 2
    ;;
esac
