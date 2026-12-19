"""Universal input validation. Rejects malformed proposals before any rule runs.

Coercion is deliberately avoided — coercing hides bugs and attackers.
Rejecting loudly puts the failure into the proof log so it's auditable."""

import math

MAX_TARGET_LEN = 256


def validate_proposal(proposal) -> str | None:
    if not isinstance(proposal, dict):
        return "proposal must be a dict"

    action = proposal.get("action")
    if not isinstance(action, str) or not action:
        return "action must be a non-empty string"

    target = proposal.get("target")
    if not isinstance(target, str):
        return f"target must be a string, got {type(target).__name__}"
    if not target:
        return "target must be non-empty"
    if len(target) > MAX_TARGET_LEN:
        return f"target too long ({len(target)} > {MAX_TARGET_LEN})"

    rule_id = proposal.get("rule_id")
    if not isinstance(rule_id, str) or not rule_id:
        return "rule_id must be a non-empty string"

    params = proposal.get("params", {})
    if not isinstance(params, dict):
        return f"params must be a dict, got {type(params).__name__}"
    for k in params:
        if not isinstance(k, str):
            return f"param key must be string, got {type(k).__name__}"

    if action == "transfer":
        return _validate_transfer_params(params)

    return None


def _validate_transfer_params(params):
    if "amount" not in params:
        return None    # missing amount handled by rule's 'requires'

    amt = params["amount"]
    if isinstance(amt, bool):    # bool is subclass of int — reject explicitly
        return "amount must be a number, not bool"
    if not isinstance(amt, (int, float)):
        return f"amount must be a number, got {type(amt).__name__}"
    if math.isnan(amt):
        return "amount is NaN"
    if math.isinf(amt):
        return "amount is infinite"
    if amt <= 0:
        return "amount must be positive"

    if "account" in params:
        acct = params["account"]
        if not isinstance(acct, str):
            return f"account must be a string, got {type(acct).__name__}"
        if not acct:
            return "account must be non-empty"

    return None
