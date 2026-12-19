"""Reject if the rule is designed for a different action than the proposal."""


def check(action: str, rule: dict):
    if rule.get("action") != action:
        return f"rule {rule['id']} does not authorize action {action!r}"
    return None
