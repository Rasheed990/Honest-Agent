"""Run the pre-scoring checks. Returns a reason string, or None if all pass."""

from .known_action import check as known_action
from .rule_exists import check as rule_exists
from .rule_matches_action import check as rule_matches_action
from .required_params import check as required_params


def run_pre_checks(action, rule_id, rules, params):
    err = known_action(action)
    if err:
        return err
    err = rule_exists(rule_id, rules)
    if err:
        return err
    rule = rules[rule_id]
    err = rule_matches_action(action, rule)
    if err:
        return err
    err = required_params(rule, params)
    if err:
        return err
    return None
