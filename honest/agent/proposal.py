"""Build the dict the Judge expects. Agent proposes only — never evidence or score."""


def make_proposal(action: str, target: str, rule_id: str, **params) -> dict:
    return {
        "action": action,
        "target": str(target),
        "rule_id": rule_id,
        "params": params,
    }
