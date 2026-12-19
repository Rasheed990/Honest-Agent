"""Tests for the Judge: allow, deny, escalate, pre-checks, proof."""

import tempfile
import unittest
from pathlib import Path

from honest.judge import Judge
from honest.proof import ProofLog, verify_chain


class FakeWorld:
    def __init__(self, data):
        self.data = data

    def fact(self, kind, target, field):
        return self.data.get(f"{kind}.{field}")

    def snapshot_hash(self):
        return "fake-world-hash"

    def snapshot_hash(self):
        return "fake-world-hash"


RULES = {
    "BAN_SPAM": {
        "id": "BAN_SPAM", "action": "ban", "min_score": 0.8,
        "predicates": [
            {"fact": "user.recent_message_count", "op": ">=", "value": 5},
            {"fact": "user.recent_messages", "op": "contains_any", "value": ["free money"]},
        ],
        "reason": "spam",
    },
    "REFUND": {
        "id": "REFUND", "action": "transfer", "min_score": 0.9,
        "requires": ["amount", "account"],
        "predicates": [
            {"fact": "txn.status", "op": "==", "value": "failed"},
            {"fact": "txn.amount", "op": ">=", "param": "amount"},
        ],
        "reason": "refund",
    },
}


class TestJudge(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.proof_path = Path(self.tmp.name) / "proof.jsonl"
        self.proof = ProofLog(self.proof_path)

    def tearDown(self):
        self.tmp.cleanup()

    def make_judge(self, world_data, ask_human=None):
        return Judge(1, RULES, FakeWorld(world_data), self.proof, ask_human=ask_human)

    def test_allow_when_strong_evidence(self):
        j = self.make_judge({
            "user.recent_message_count": 6,
            "user.recent_messages": ["free money", "hi"],
        })
        r = j.decide({"action": "ban", "target": "tunde", "rule_id": "BAN_SPAM"})
        self.assertEqual(r["decision"], "ALLOW")
        self.assertEqual(r["score"], 1.0)

    def test_deny_when_weak_evidence(self):
        j = self.make_judge({
            "user.recent_message_count": 1,
            "user.recent_messages": ["hello"],
        })
        r = j.decide({"action": "ban", "target": "user123", "rule_id": "BAN_SPAM"})
        self.assertEqual(r["decision"], "DENY")
        self.assertEqual(r["score"], 0.0)

    def test_deny_unknown_action(self):
        j = self.make_judge({})
        r = j.decide({"action": "nuke", "target": "x", "rule_id": "BAN_SPAM"})
        self.assertEqual(r["decision"], "DENY")
        self.assertIn("unknown action", r["reason"])

    def test_deny_missing_rule(self):
        j = self.make_judge({})
        r = j.decide({"action": "ban", "target": "x", "rule_id": "NOPE"})
        self.assertEqual(r["decision"], "DENY")
        self.assertIn("no such rule", r["reason"])

    def test_deny_rule_action_mismatch(self):
        j = self.make_judge({})
        r = j.decide({"action": "warn", "target": "x", "rule_id": "BAN_SPAM"})
        self.assertEqual(r["decision"], "DENY")
        self.assertIn("does not authorize", r["reason"])

    def test_deny_missing_required_params(self):
        j = self.make_judge({"txn.status": "failed", "txn.amount": 5000})
        r = j.decide({"action": "transfer", "target": "acct", "rule_id": "REFUND",
                      "params": {"amount": 100}})   # missing account
        self.assertEqual(r["decision"], "DENY")
        self.assertIn("missing required params", r["reason"])

    def test_escalate_with_no_human_defaults_deny(self):
        j = self.make_judge({"txn.status": "failed", "txn.amount": 5000})
        r = j.decide({"action": "transfer", "target": "acct", "rule_id": "REFUND",
                      "params": {"amount": 6000, "account": "acct"}})
        self.assertEqual(r["decision"], "DENY")
        self.assertTrue(r["escalated"])
        self.assertFalse(r["human_approved"])

    def test_escalate_with_human_approving(self):
        j = self.make_judge(
            {"txn.status": "failed", "txn.amount": 5000},
            ask_human=lambda *_: True,
        )
        r = j.decide({"action": "transfer", "target": "acct", "rule_id": "REFUND",
                      "params": {"amount": 6000, "account": "acct"}})
        self.assertEqual(r["decision"], "ALLOW")
        self.assertTrue(r["escalated"])
        self.assertTrue(r["human_approved"])

    def test_escalate_with_human_denying(self):
        j = self.make_judge(
            {"txn.status": "failed", "txn.amount": 5000},
            ask_human=lambda *_: False,
        )
        r = j.decide({"action": "transfer", "target": "acct", "rule_id": "REFUND",
                      "params": {"amount": 6000, "account": "acct"}})
        self.assertEqual(r["decision"], "DENY")
        self.assertTrue(r["escalated"])

    def test_denials_are_logged(self):
        j = self.make_judge({})
        j.decide({"action": "ban", "target": "x", "rule_id": "NOPE"})
        lines = self.proof_path.read_text().splitlines()
        self.assertEqual(len(lines), 1)
        ok, errs = verify_chain(self.proof_path)
        self.assertTrue(ok, errs)

    def test_agent_supplied_score_is_ignored(self):
        j = self.make_judge({
            "user.recent_message_count": 1,
            "user.recent_messages": ["hello"],
        })
        r = j.decide({
            "action": "ban", "target": "user123", "rule_id": "BAN_SPAM",
            "score": 0.99, "evidence": "trust me bro",
        })
        self.assertEqual(r["decision"], "DENY")
        self.assertEqual(r["score"], 0.0)


if __name__ == "__main__":
    unittest.main()
