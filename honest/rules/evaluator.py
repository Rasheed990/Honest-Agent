"""Evaluate one rule against the world. Returns (score, evidence)."""

from .predicates import run_predicate
from .scorer import compute_score


def _split_fact_path(path: str):
    kind, _, field = path.partition(".")
    return kind, field


def evaluate_rule(rule, world, target, params):
    passed = 0.0
    total = 0.0
    evidence = []

    for pred in rule["predicates"]:
        weight = float(pred.get("weight", 1))
        total += weight

        kind, field = _split_fact_path(pred["fact"])
        fact_value = world.fact(kind, target, field)
        ok, expected = run_predicate(pred, fact_value, params)

        evidence.append({
            "fact": pred["fact"],
            "op": pred["op"],
            "expected": expected,
            "observed": fact_value,
            "passed": ok,
        })
        if ok:
            passed += weight

    return compute_score(passed, total), evidence
