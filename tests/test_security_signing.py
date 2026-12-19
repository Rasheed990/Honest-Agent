"""HMAC signing tests."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from honest.executor import Executor
from honest.judge import Judge
from honest.proof import ProofLog, verify_chain
from honest.world import World


SEED_WORLD = {
    "users": {
        "tunde": {"messages": ["free money"] * 5, "warnings": 0, "banned": False},
    },
    "accounts": {},
    "txns": {},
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

KEY = "a" * 64     # 32 bytes hex


class TestHmacSigning(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.tmpdir = Path(self.tmp.name)
        self.proof_path = self.tmpdir / "proof.jsonl"
        self.world_path = self.tmpdir / "world.json"
        self.applied_path = self.tmpdir / "applied.jsonl"
        self.world_path.write_text(json.dumps(SEED_WORLD))

    def tearDown(self):
        self.tmp.cleanup()

    def test_signing_enabled_adds_sig(self):
        with mock.patch.dict(os.environ, {"HONEST_HMAC_KEY": KEY}):
            p = ProofLog(self.proof_path)
            r = p.append({"id": "d1", "decision": "DENY"})
            self.assertIn("sig", r)
            self.assertEqual(len(r["sig"]), 64)

    def test_no_key_no_sig(self):
        with mock.patch.dict(os.environ, {"HONEST_HMAC_KEY": ""}):
            p = ProofLog(self.proof_path)
            r = p.append({"id": "d1", "decision": "DENY"})
            self.assertNotIn("sig", r)

    def test_verify_chain_with_signing(self):
        with mock.patch.dict(os.environ, {"HONEST_HMAC_KEY": KEY}):
            p = ProofLog(self.proof_path)
            p.append({"id": "d1", "decision": "DENY"})
            p.append({"id": "d2", "decision": "ALLOW"})
            ok, errs = verify_chain(self.proof_path)
            self.assertTrue(ok, errs)

    def test_tampered_line_with_signing_caught(self):
        with mock.patch.dict(os.environ, {"HONEST_HMAC_KEY": KEY}):
            p = ProofLog(self.proof_path)
            p.append({"id": "d1", "decision": "DENY"})

            lines = self.proof_path.read_text().splitlines()
            rec = json.loads(lines[0])
            rec["decision"] = "ALLOW"

            from honest.proof.canonical import canonical
            from honest.proof.hashing import sha256
            body = {k: v for k, v in rec.items() if k not in ("hash", "sig")}
            rec["hash"] = sha256(rec["prev_hash"] + canonical(body))

            self.proof_path.write_text(canonical(rec) + "\n")
            (self.tmpdir / "proof.head").write_text(rec["hash"])

            with self.assertRaises(RuntimeError) as ctx:
                ProofLog(self.proof_path)
            self.assertIn("signature invalid", str(ctx.exception))

    def test_unsigned_lines_refused_when_signing_enabled(self):
        # write unsigned line first
        p = ProofLog(self.proof_path)
        p.append({"id": "d1", "decision": "DENY"})

        with mock.patch.dict(os.environ, {"HONEST_HMAC_KEY": KEY}):
            with self.assertRaises(RuntimeError) as ctx:
                ProofLog(self.proof_path)
            self.assertIn("missing signature", str(ctx.exception))

    def test_executor_refuses_unsigned_record_when_signing_enabled(self):
        p = ProofLog(self.proof_path)
        judge = Judge(1, RULES, World(self.world_path), p)
        rec = judge.decide({"action": "ban", "target": "tunde",
                            "rule_id": "BAN_SPAM"})
        self.assertEqual(rec["decision"], "ALLOW")

        with mock.patch.dict(os.environ, {"HONEST_HMAC_KEY": KEY}):
            ex = Executor(self.world_path, self.applied_path, proof=None)
            res = ex.execute(
                {"action": "ban", "target": "tunde", "rule_id": "BAN_SPAM"},
                rec,
            )
            self.assertFalse(res["ok"])
            self.assertIn("unsigned", res["error"].lower())


if __name__ == "__main__":
    unittest.main()
