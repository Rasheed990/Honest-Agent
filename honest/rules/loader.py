"""Load rules.json and index rules by id."""

import json
from pathlib import Path

from .schema import validate_rule


def load_rules(path="rules.json"):
    data = json.loads(Path(path).read_text())
    version = data.get("version", 1)
    rules = {}
    for rule in data["rules"]:
        validate_rule(rule)
        rules[rule["id"]] = rule
    return version, rules
