"""Tests for predicate dispatch and rule evaluation."""

import unittest

from honest.rules import evaluate_rule
from honest.rules.predicates import run_predicate


class FakeWorld:
    def __init__(self, data):
        self.data = data

    def fact(self, kind, target, field):
        return self.data.get(f"{kind}.{field}")


class TestPredicates(unittest.TestCase):
    def test_gte(self):
        self.assertTrue(run_predicate({"op": ">=", "value": 5}, 5, {})[0])
        self.assertFalse(run_predicate({"op": ">=", "value": 5}, 4, {})[0])

    def test_lte(self):
        self.assertTrue(run_predicate({"op": "<=", "value": 5}, 5, {})[0])
        self.assertFalse(run_predicate({"op": "<=", "value": 5}, 6, {})[0])

    def test_eq_neq(self):
        self.assertTrue(run_predicate({"op": "==", "value": "x"}, "x", {})[0])
        self.assertTrue(run_predicate({"op": "!=", "value": "x"}, "y", {})[0])

    def test_in(self):
        self.assertTrue(run_predicate({"op": "in", "value": ["a", "b"]}, "a", {})[0])
        self.assertFalse(run_predicate({"op": "in", "value": ["a", "b"]}, "c", {})[0])

    def test_contains_any_case_insensitive(self):
        ok, _ = run_predicate(
            {"op": "contains_any", "value": ["SPAM"]},
            ["you are spam", "hi"], {})
        self.assertTrue(ok)

    def test_matches_regex(self):
        ok, _ = run_predicate({"op": "matches", "value": r"\d+"}, "abc123", {})
        self.assertTrue(ok)
        ok, _ = run_predicate({"op": "matches", "value": r"\d+"}, "abc", {})
        self.assertFalse(ok)

    def test_none_fact_fails_safe(self):
        self.assertFalse(run_predicate({"op": ">=", "value": 5}, None, {})[0])
        self.assertFalse(run_predicate({"op": "contains_any", "value": ["x"]}, None, {})[0])

    def test_param_lookup(self):
        ok, expected = run_predicate(
            {"op": ">=", "param": "min"}, 10, {"min": 5})
        self.assertTrue(ok)
        self.assertEqual(expected, 5)

    def test_unknown_op_returns_false(self):
        ok, _ = run_predicate({"op": "weird", "value": 1}, 1, {})
        self.assertFalse(ok)


class TestEvaluateRule(unittest.TestCase):
    def test_all_pass_score_1(self):
        world = FakeWorld({
            "user.recent_message_count": 6,
            "user.recent_messages": ["free money", "hi"],
        })
        rule = {
            "id": "R", "action": "ban",
            "predicates": [
                {"fact": "user.recent_message_count", "op": ">=", "value": 5},
                {"fact": "user.recent_messages", "op": "contains_any", "value": ["free money"]},
            ],
        }
        score, ev = evaluate_rule(rule, world, "tunde", {})
        self.assertEqual(score, 1.0)
        self.assertTrue(all(e["passed"] for e in ev))

    def test_half_pass_score_half(self):
        world = FakeWorld({
            "user.recent_message_count": 1,
            "user.recent_messages": ["free money"],
        })
        rule = {
            "id": "R", "action": "ban",
            "predicates": [
                {"fact": "user.recent_message_count", "op": ">=", "value": 5},
                {"fact": "user.recent_messages", "op": "contains_any", "value": ["free money"]},
            ],
        }
        score, _ = evaluate_rule(rule, world, "x", {})
        self.assertEqual(score, 0.5)

    def test_weighted_predicates(self):
        world = FakeWorld({"user.a": 1, "user.b": 1})
        rule = {
            "id": "R", "action": "ban",
            "predicates": [
                {"fact": "user.a", "op": "==", "value": 1, "weight": 3},
                {"fact": "user.b", "op": "==", "value": 999, "weight": 1},
            ],
        }
        score, _ = evaluate_rule(rule, world, "x", {})
        self.assertEqual(score, 0.75)


if __name__ == "__main__":
    unittest.main()
