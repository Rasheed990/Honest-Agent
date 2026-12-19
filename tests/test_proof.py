"""Tests for the proof log: append, chain, tamper detection."""

import json
import tempfile
import unittest
from pathlib import Path

from honest.proof import ProofLog, verify_chain


class TestProofLog(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "proof.jsonl"

    def tearDown(self):
        self.tmp.cleanup()

    def test_append_creates_chain(self):
        p = ProofLog(self.path)
        r1 = p.append({"id": "d1", "decision": "ALLOW"})
        r2 = p.append({"id": "d2", "decision": "DENY"})
        self.assertEqual(r1["prev_hash"], "GENESIS")
        self.assertEqual(r2["prev_hash"], r1["hash"])
        ok, errs = verify_chain(self.path)
        self.assertTrue(ok, errs)

    def test_verify_empty_file(self):
        Path(self.path).touch()
        ok, errs = verify_chain(self.path)
        self.assertTrue(ok)

    def test_verify_missing_file(self):
        ok, errs = verify_chain(Path(self.tmp.name) / "nope.jsonl")
        self.assertTrue(ok)

    def test_tampered_line_breaks_chain(self):
        p = ProofLog(self.path)
        p.append({"id": "d1", "decision": "ALLOW"})
        p.append({"id": "d2", "decision": "DENY"})

        lines = self.path.read_text().splitlines()
        rec = json.loads(lines[0])
        rec["decision"] = "DENY"   # actually change something
        lines[0] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
        self.path.write_text("\n".join(lines) + "\n")

        ok, errs = verify_chain(self.path)
        self.assertFalse(ok)
        self.assertTrue(any("hash mismatch" in e for e in errs))

    def test_reload_continues_chain(self):
        p1 = ProofLog(self.path)
        p1.append({"id": "d1", "decision": "ALLOW"})
        p2 = ProofLog(self.path)
        r2 = p2.append({"id": "d2", "decision": "DENY"})
        ok, errs = verify_chain(self.path)
        self.assertTrue(ok, errs)
        self.assertEqual(r2["id"], "d2")


if __name__ == "__main__":
    unittest.main()
