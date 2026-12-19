"""Security tests for 11A: truncation, TOCTOU, replay, random ids."""

import json
import tempfile
import unittest
from pathlib import Path

from honest.executor import Executor
from honest.judge import Judge
from honest.proof import ProofLog, verify_chain
from honest.world import World


SEED_WORLD = {
    "users": {
        "tunde": {"messages": ["free money"] * 5, "warnings": 0, "banned": False},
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
            {"fact": "user.recent_messages", "op": "contains_any",
             "value": ["free money"]},
        ],
        "reason": "spam",
    },
}


class TestTruncation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "proof.jsonl"

    def tearDown(self):
        self.tmp.cleanup()

    def test_anchor_detects_last_line_delete(self):
        p = ProofLog(self.path)
        p.append({"id": "d1", "decision": "ALLOW"})
        p.append({"id": "d2", "decision": "DENY"})
        lines = self.path.read_text().splitlines()
        self.path.write_text("\n".join(lines[:-1]) + "\n")
        with self.assertRaises(RuntimeError):
            ProofLog(self.path)

    def test_anchor_detects_full_wipe(self):
        p = ProofLog(self.path)
        p.append({"id": "d1", "decision": "ALLOW"})
        self.path.write_text("")
        with self.assertRaises(RuntimeError):
            ProofLog(self.path)

    def test_normal_reload_works(self):
        p1 = ProofLog(self.path)
        p1.append({"id": "d1", "decision": "ALLOW"})
        p2 = ProofLog(self.path)
        p2.append({"id": "d2", "decision": "DENY"})
        ok, _ = verify_chain(self.path)
        self.assertTrue(ok)

    def test_first_append_creates_anchor(self):
        p = ProofLog(self.path)
        p.append({"id": "d1", "decision": "ALLOW"})
        anchor = (Path(self.tmp.name) / "proof.head").read_text()
        self.assertTrue(len(anchor) == 64)


class TestActionId(unittest.TestCase):
    def test_unique_under_load(self):
        from honest.judge.action_id import make_action_id
        seen = set()
        for _ in range(1000):
            aid = make_action_id("user1")
            self.assertNotIn(aid, seen)
            seen.add(aid)

    def test_ids_change_across_calls(self):
        from honest.judge.action_id import make_action_id
        self.assertNotEqual(make_action_id("user1"), make_action_id("user1"))


class TestWorldTOCTOU(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.tmpdir = Path(self.tmp.name)
        self.world_path = self.tmpdir / "world.json"
        self.proof_path = self.tmpdir / "proof.jsonl"
        self.applied_path = self.tmpdir / "applied.jsonl"
        self.world_path.write_text(json.dumps(SEED_WORLD))

        self.proof = ProofLog(self.proof_path)
        self.judge = Judge(1, RULES, World(self.world_path), self.proof)
        self.executor = Executor(self.world_path, self.applied_path,
                                 proof=self.proof)

    def tearDown(self):
        self.tmp.cleanup()

    def test_world_change_between_judge_and_executor_blocked(self):
        proposal = {"action": "ban", "target": "tunde", "rule_id": "BAN_SPAM"}
        rec = self.judge.decide(proposal)
        self.assertEqual(rec["decision"], "ALLOW")

        # attacker modifies world after judge decided
        tampered = json.loads(self.world_path.read_text())
        tampered["users"]["tunde"]["messages"] = ["clean"]
        self.world_path.write_text(json.dumps(tampered))

        res = self.executor.execute(proposal, rec)
        self.assertFalse(res["ok"])
        self.assertIn("world changed", res["error"].lower())

    def test_clean_flow_still_works(self):
        proposal = {"action": "ban", "target": "tunde", "rule_id": "BAN_SPAM"}
        rec = self.judge.decide(proposal)
        res = self.executor.execute(proposal, rec)
        self.assertTrue(res["ok"])
        self.assertTrue(
            json.loads(self.world_path.read_text())["users"]["tunde"]["banned"]
        )


class TestProofChainIdempotency(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.tmpdir = Path(self.tmp.name)
        self.world_path = self.tmpdir / "world.json"
        self.proof_path = self.tmpdir / "proof.jsonl"
        self.applied_path = self.tmpdir / "applied.jsonl"
        self.world_path.write_text(json.dumps(SEED_WORLD))

    def tearDown(self):
        self.tmp.cleanup()

    def test_wiping_applied_jsonl_does_not_enable_replay(self):
        proof = ProofLog(self.proof_path)
        judge = Judge(1, RULES, World(self.world_path), proof)
        ex1 = Executor(self.world_path, self.applied_path, proof=proof)
        proposal = {"action": "ban", "target": "tunde", "rule_id": "BAN_SPAM"}
        rec = judge.decide(proposal)
        first = ex1.execute(proposal, rec)
        self.assertTrue(first["ok"])

        # attacker wipes applied.jsonl to try to replay
        self.applied_path.unlink()

        # fresh executor, fresh applied set, same proof chain
        proof2 = ProofLog(self.proof_path)
        ex2 = Executor(self.world_path, self.applied_path, proof=proof2)
        res = ex2.execute(proposal, rec)
        self.assertFalse(res["ok"])
        self.assertIn("already applied", res["error"])


if __name__ == "__main__":
    unittest.main()


class _FakeWorld:
    def fact(self, kind, target, field):
        return None

    def snapshot_hash(self):
        return "fake-hash"


class TestInputGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.proof = ProofLog(Path(self.tmp.name) / "proof.jsonl")
        self.judge = Judge(1, RULES, _FakeWorld(), self.proof)

    def tearDown(self):
        self.tmp.cleanup()

    def test_target_must_be_string(self):
        r = self.judge.decide({"action": "ban", "target": 123,
                               "rule_id": "BAN_SPAM"})
        self.assertEqual(r["decision"], "DENY")
        self.assertIn("target must be a string", r["reason"])

    def test_target_must_be_non_empty(self):
        r = self.judge.decide({"action": "ban", "target": "",
                               "rule_id": "BAN_SPAM"})
        self.assertEqual(r["decision"], "DENY")
        self.assertIn("non-empty", r["reason"])

    def test_target_length_cap(self):
        r = self.judge.decide({"action": "ban", "target": "x" * 1000,
                               "rule_id": "BAN_SPAM"})
        self.assertEqual(r["decision"], "DENY")
        self.assertIn("too long", r["reason"])

    def test_amount_must_be_number(self):
        r = self.judge.decide({"action": "transfer", "target": "acct",
                               "rule_id": "REFUND",
                               "params": {"amount": "5000", "account": "acct"}})
        self.assertEqual(r["decision"], "DENY")
        self.assertIn("number", r["reason"])

    def test_amount_bool_rejected(self):
        r = self.judge.decide({"action": "transfer", "target": "acct",
                               "rule_id": "REFUND",
                               "params": {"amount": True, "account": "acct"}})
        self.assertEqual(r["decision"], "DENY")
        self.assertIn("not bool", r["reason"])

    def test_amount_negative_rejected(self):
        r = self.judge.decide({"action": "transfer", "target": "acct",
                               "rule_id": "REFUND",
                               "params": {"amount": -5000, "account": "acct"}})
        self.assertEqual(r["decision"], "DENY")
        self.assertIn("positive", r["reason"])

    def test_amount_nan_rejected(self):
        r = self.judge.decide({"action": "transfer", "target": "acct",
                               "rule_id": "REFUND",
                               "params": {"amount": float("nan"),
                                          "account": "acct"}})
        self.assertEqual(r["decision"], "DENY")
        self.assertIn("NaN", r["reason"])

    def test_amount_inf_rejected(self):
        r = self.judge.decide({"action": "transfer", "target": "acct",
                               "rule_id": "REFUND",
                               "params": {"amount": float("inf"),
                                          "account": "acct"}})
        self.assertEqual(r["decision"], "DENY")
        self.assertIn("infinite", r["reason"])

    def test_params_not_dict_rejected(self):
        r = self.judge.decide({"action": "ban", "target": "tunde",
                               "rule_id": "BAN_SPAM", "params": "oops"})
        self.assertEqual(r["decision"], "DENY")
        self.assertIn("params must be a dict", r["reason"])

    def test_rule_id_must_be_string(self):
        r = self.judge.decide({"action": "ban", "target": "tunde",
                               "rule_id": 123})
        self.assertEqual(r["decision"], "DENY")
        self.assertIn("rule_id must be", r["reason"])

    def test_malformed_input_still_logged(self):
        self.judge.decide({"action": "ban", "target": 123, "rule_id": "BAN_SPAM"})
        lines = (Path(self.tmp.name) / "proof.jsonl").read_text().splitlines()
        self.assertEqual(len(lines), 1)
        ok, _ = verify_chain(Path(self.tmp.name) / "proof.jsonl")
        self.assertTrue(ok)


class TestRulesIntegrity(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.tmpdir = Path(self.tmp.name)
        self.rules_path = self.tmpdir / "rules.json"
        self.rules_path.write_text(
            json.dumps({"version": 1, "rules": list(RULES.values())})
        )
        self.proof = ProofLog(self.tmpdir / "proof.jsonl")
        from honest.rules import load_rules
        version, rules = load_rules(self.rules_path)
        self.judge = Judge(version, rules, _FakeWorld(), self.proof,
                           rules_path=self.rules_path)

    def tearDown(self):
        self.tmp.cleanup()

    def test_rules_change_on_disk_denied(self):
        data = json.loads(self.rules_path.read_text())
        data["rules"].append({
            "id": "ALLOW_ALL",
            "action": "ban",
            "min_score": 0.0,
            "predicates": [
                {"fact": "user.recent_message_count", "op": ">=", "value": 0}
            ],
        })
        self.rules_path.write_text(json.dumps(data))
        r = self.judge.decide({"action": "ban", "target": "tunde",
                               "rule_id": "BAN_SPAM"})
        self.assertEqual(r["decision"], "DENY")
        self.assertIn("rules.json changed", r["reason"])

    def test_rules_file_deleted_denied(self):
        self.rules_path.unlink()
        r = self.judge.decide({"action": "ban", "target": "tunde",
                               "rule_id": "BAN_SPAM"})
        self.assertEqual(r["decision"], "DENY")
        self.assertIn("disappeared", r["reason"])

    def test_clean_rules_proceed(self):
        r = self.judge.decide({"action": "ban", "target": "tunde",
                               "rule_id": "BAN_SPAM"})
        # fake world → no facts → score 0 → DENY from scoring, not from guard
        self.assertEqual(r["decision"], "DENY")
        self.assertNotIn("rules.json changed", r["reason"])
