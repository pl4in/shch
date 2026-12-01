import copy

import jsonschema
import pytest
import rules
import yaml


def write(tmp_path, data):
    path = tmp_path / "rules.yaml"
    path.write_text(yaml.safe_dump(data))
    return path


def test_committed_rules_are_valid():
    data = rules.load()
    assert [r["id"] for r in data["rules"]] == ["R-01", "R-02", "R-03", "R-04", "R-05"]


@pytest.mark.parametrize(
    "change",
    [
        {"detector": "unknown"},
        {"action": "rm_rf"},
        {"cooldownSec": 29},
        {"cooldownSec": 3601},
        {"target": "shch-app"},
        {"params": {"threshold": 5, "windowSec": 600}},
        {"params": {"threshold": 5, "windowSec": 600, "banSec": 900, "x": 1}},
        {"enabled": "yes"},
        {"extra": 1},
    ],
)
def test_bad_rule_is_rejected(tmp_path, change):
    data = copy.deepcopy(rules.load())
    data["rules"][0].update(change)
    with pytest.raises(jsonschema.ValidationError):
        rules.load(write(tmp_path, data))


def test_duplicate_detector_is_rejected(tmp_path):
    data = copy.deepcopy(rules.load())
    data["rules"].append({**data["rules"][0], "id": "R-06"})
    with pytest.raises(ValueError, match="duplicate detector"):
        rules.load(write(tmp_path, data))


def test_throttle_cannot_raise_the_limit(tmp_path):
    data = copy.deepcopy(rules.load())
    data["rules"][2]["params"]["cpus"] = 2
    with pytest.raises(jsonschema.ValidationError):
        rules.load(write(tmp_path, data))


def test_ban_shorter_than_window_is_rejected(tmp_path):
    data = copy.deepcopy(rules.load())
    data["rules"][0]["params"]["banSec"] = 599
    with pytest.raises(ValueError, match="banSec"):
        rules.load(write(tmp_path, data))
