"""Detect rules.json tampering mid-run.

If the rule set changes between Judge startup and any decision, refuse.
An attacker who edits rules.json to add an allow-all rule is caught."""

import json
from pathlib import Path

from ..proof.canonical import canonical
from ..proof.hashing import sha256


class RulesGuard:
    def __init__(self, rules: dict, path=None):
        self.path = Path(path) if path else None
        self.baseline_hash = self._hash(rules)

    @staticmethod
    def _hash(rules: dict) -> str:
        return sha256(canonical(rules))

    def check(self, current_rules: dict) -> str | None:
        if self.path is not None:
            if not self.path.exists():
                return "rules.json disappeared"
            try:
                fresh = json.loads(self.path.read_text())
            except json.JSONDecodeError as e:
                return f"rules.json unparseable: {e}"
            fresh_rules = {r["id"]: r for r in fresh.get("rules", [])}
            if self._hash(fresh_rules) != self.baseline_hash:
                return "rules.json changed on disk after judge started"
        if self._hash(current_rules) != self.baseline_hash:
            return "rules dict mutated in memory"
        return None
