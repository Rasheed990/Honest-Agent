"""Reject if the named rule_id is not in the rule set."""


def check(rule_id, rules):
    if not rule_id or rule_id not in rules:
        return f"no such rule: {rule_id!r}"
    return None
