"""Reject if the rule requires params the proposal didn't supply."""


def check(rule: dict, params: dict):
    missing = [f for f in rule.get("requires", []) if params.get(f) in (None, "")]
    if missing:
        return f"missing required params: {missing}"
    return None
