"""Basic shape check for a single rule. Raises on anything clearly wrong."""

REQUIRED_KEYS = {"id", "action", "predicates"}


def validate_rule(rule: dict) -> None:
    missing = REQUIRED_KEYS - rule.keys()
    if missing:
        raise ValueError(f"rule missing keys: {sorted(missing)}")
    if not isinstance(rule["predicates"], list) or not rule["predicates"]:
        raise ValueError(f"rule {rule['id']}: predicates must be a non-empty list")
    for p in rule["predicates"]:
        if "fact" not in p or "op" not in p:
            raise ValueError(f"rule {rule['id']}: predicate needs fact + op: {p}")
