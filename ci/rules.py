"""Validates rules/rules.yaml (FR-7). With --json, prints it as compact JSON."""

import json
import sys
from pathlib import Path

import jsonschema
import yaml

RULES = Path(__file__).resolve().parent.parent / "rules"
SSM_STANDARD_LIMIT = 4096


def load(path: Path = RULES / "rules.yaml") -> dict:
    data = yaml.safe_load(path.read_text())
    schema = json.loads((RULES / "rules.schema.json").read_text())
    jsonschema.Draft202012Validator(schema).validate(data)
    for key in ("id", "detector"):
        values = [rule[key] for rule in data["rules"]]
        if len(values) != len(set(values)):
            raise ValueError(f"duplicate {key}")
    for rule in data["rules"]:
        params = rule["params"]
        # Otherwise the same old failures would renew a ban that just ended.
        if rule["action"] == "ban_ip" and params["banSec"] < params["windowSec"]:
            raise ValueError("banSec must not be shorter than windowSec")
    return data


def main() -> int:
    try:
        text = json.dumps(load(), separators=(",", ":"))
    except (jsonschema.ValidationError, yaml.YAMLError, ValueError) as error:
        print(f"rules.yaml is invalid: {getattr(error, 'message', error)}", file=sys.stderr)
        return 1
    if len(text.encode()) > SSM_STANDARD_LIMIT:
        print("rules.yaml is too large for an SSM parameter", file=sys.stderr)
        return 1
    print(text if "--json" in sys.argv else "rules.yaml is valid")
    return 0


if __name__ == "__main__":
    sys.exit(main())
