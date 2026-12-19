"""Tests for the Executor: proof verification, tampering, idempotency."""

import json
import tempfile
import unittest
from pathlib import Path

from honest.executor import Executor
from honest.judge import Judge
from honest.proof import ProofLog
from honest.world import World


SEED_WORLD = {
    "users": {
        "tunde": {"messages": ["free money", "click this link", "free money",
                                "click this link", "free money"], "warnings": 0, "banned": False},
        "user123": {"messages": ["hello"], "warnings": 0, "banned": False},
    },
    "accounts": {"08012345678": {"balance": 1000}},
    "txns": {"08012345678": {"status": "failed", "amount": 5000}},
}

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


class TestExecutor(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.tmpdir = Path(self.tmp.name)
        self.world_path = self.tmpdir / "world.json"
        self.proof_path = self.tmpdir / "proof.jsonl"
        self.applied_path = self.tmpdir / "applied.jsonl"
        self.world_path.write_text(json.dumps(SEED_WORLD))

        self.proof = ProofLog(self.proof_path)
        self.judge = Judge(1, RULES, World(self.world_path), self.proof)
        self.executor = Executor(self.world_path, self.applied_path, proof=self.proof)

    def tearDown(self):
        self.tmp.cleanup()

    def world(self):
        return json.loads(self.world_path.read_text())

    def test_allow_actually_bans(self):
        proposal = {"action": "ban", "target": "tunde", "rule_id": "BAN_SPAM"}
        rec = self.judge.decide(proposal)
        self.assertEqual(rec["decision"], "ALLOW")
        res = self.executor.execute(proposal, rec)
        self.assertTrue(res["ok"])
        self.assertTrue(self.world()["users"]["tunde"]["banned"])

    def test_deny_does_not_act(self):
        proposal = {"action": "ban", "target": "user123", "rule_id": "BAN_SPAM"}
        rec = self.judge.decide(proposal)
        self.assertEqual(rec["decision"], "DENY")
        res = self.executor.execute(proposal, rec)
        self.assertFalse(res["ok"])
        self.assertFalse(self.world()["users"]["user123"]["banned"])

    def test_tampered_proposal_is_refused(self):
        proposal = {"action": "ban", "target": "tunde", "rule_id": "BAN_SPAM"}
        rec = self.judge.decide(proposal)
        self.assertEqual(rec["decision"], "ALLOW")
        tampered = {"action": "ban", "target": "user123", "rule_id": "BAN_SPAM"}
        res = self.executor.execute(tampered, rec)
        self.assertFalse(res["ok"])
        self.assertIn("hash", res["error"].lower())
        self.assertFalse(self.world()["users"]["user123"]["banned"])

    def test_forged_decision_is_refused(self):
        proposal = {"action": "ban", "target": "user123", "rule_id": "BAN_SPAM"}
        rec = self.judge.decide(proposal)
        forged = dict(rec)
        forged["decision"] = "ALLOW"     # pretend judge allowed
        res = self.executor.execute(proposal, forged)
        self.assertFalse(res["ok"])
        self.assertIn("hash", res["error"].lower())

    def test_idempotency_blocks_replay(self):
        proposal = {"action": "ban", "target": "tunde", "rule_id": "BAN_SPAM"}
        rec = self.judge.decide(proposal)
        first = self.executor.execute(proposal, rec)
        self.assertTrue(first["ok"])
        second = self.executor.execute(proposal, rec)
        self.assertFalse(second["ok"])
        self.assertIn("already applied", second["error"])

    def test_transfer_adds_balance(self):
        proposal = {"action": "transfer", "target": "08012345678",
                    "rule_id": "REFUND",
                    "params": {"amount": 5000, "account": "08012345678"}}
        rec = self.judge.decide(proposal)
        self.assertEqual(rec["decision"], "ALLOW")
        res = self.executor.execute(proposal, rec)
        self.assertTrue(res["ok"])
        self.assertEqual(self.world()["accounts"]["08012345678"]["balance"], 6000)


if __name__ == "__main__":
    unittest.main()
