import os
import subprocess

import pytest
from conftest import ROOT

NEW = "sha256:" + "a" * 64
OLD = "sha256:" + "b" * 64
SHA = "c" * 40

# Records each call. FAIL lists document=value pairs whose command should fail.
AWS = r"""
echo "$*" >> "$LOG"
case "$2" in
  get-parameter)
    case "$4" in
      /shch/instance_id) echo i-0123456789abcdef0 ;;
      /shch/app/current_digest) echo "$CURRENT" ;;
    esac ;;
  send-command)
    [[ "${SEND_FAILS:-}" ]] && exit 255
    echo "$4|$8" ;;
  get-command-invocation)
    if [[ "$*" == *"--query Status"* ]]; then
      if [[ " $FAIL " == *" $4 "* ]]; then echo Failed; else echo Success; fi
    fi ;;
esac
"""


@pytest.fixture
def deploy(tmp_path, fake):
    fake("aws", AWS)
    rules = tmp_path / "rules.json"
    rules.write_text('{"version":1}')
    log = tmp_path / "log"

    def run(current=OLD, fail="", digest=NEW, **extra):
        log.write_text("")
        result = subprocess.run(
            [ROOT / "ci/deploy.sh"],
            env={
                **os.environ, "LOG": str(log), "CURRENT": current, "FAIL": fail,
                "HEAD_SHA": SHA, "IMAGE": "ghcr.io/x/y", "DIGEST": digest,
                "RULES_JSON": str(rules), "POLL_SECONDS": "0", "POLL_LIMIT": "3", **extra,
            },
            capture_output=True, text=True, timeout=30,
        )
        calls = log.read_text().splitlines()
        return result, [c for c in calls if "send-command" in c], [c for c in calls if "put-parameter" in c]

    return run


def test_success_records_both_digests_in_order(deploy):
    result, sent, puts = deploy()
    assert result.returncode == 0, result.stderr
    assert "shch-install" in sent[0] and SHA in sent[0]
    assert "shch-deploy" in sent[1] and NEW in sent[1]
    assert len(sent) == 2
    assert "/shch/app/prev_digest" in puts[0] and OLD in puts[0]
    assert "/shch/app/current_digest" in puts[1] and NEW in puts[1]
    assert "/shch/rules" in puts[2]
    assert "::add-mask::i-0123456789abcdef0" in result.stdout


def test_failed_smoke_test_rolls_back_and_changes_nothing(deploy):
    result, sent, puts = deploy(fail=f"shch-deploy|digest={NEW}")
    assert result.returncode == 1
    assert OLD in sent[-1] and "shch-deploy" in sent[-1]
    assert puts == []


def test_failed_install_rolls_back_without_deploying(deploy):
    result, sent, puts = deploy(fail=f"shch-install|commit={SHA}")
    assert result.returncode == 1
    assert not any(NEW in call for call in sent)
    assert OLD in sent[-1]
    assert puts == []


def test_first_deploy_failure_only_fails(deploy):
    result, sent, puts = deploy(current="none", fail=f"shch-deploy|digest={NEW}")
    assert result.returncode == 1
    assert len(sent) == 2
    assert puts == []


def test_send_failure_is_a_failure(deploy):
    result, _, puts = deploy(SEND_FAILS="1")
    assert result.returncode == 1
    assert puts == []


def test_redeploying_the_same_digest_keeps_previous(deploy):
    result, _, puts = deploy(current=NEW)
    assert result.returncode == 0
    assert not any("prev_digest" in call for call in puts)


@pytest.mark.parametrize("digest", ["latest", "sha256:abc", NEW + ";id"])
def test_bad_digest_is_refused_before_any_call(deploy, digest):
    result, sent, _ = deploy(digest=digest)
    assert result.returncode == 2
    assert sent == []
