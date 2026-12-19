"""The Judge blocks a bad ban."""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from honest.judge import Judge
from honest.proof import ProofLog
from honest.rules import load_rules
from honest.world import World

version, rules = load_rules("rules.json")
judge = Judge(version, rules, World("world.json"), ProofLog("proof.jsonl"))

proposal = {
    "action": "ban",
    "target": "user123",
    "rule_id": "BAN_BECAUSE_I_DONT_LIKE_HIM",
    "params": {},
}

record = judge.decide(proposal)

print("proposal: ban user123 because 'I don't like him'")
print(f"judge:    {record['decision']} — {record['reason']}")
print()
print("proof line written to proof.jsonl:")
print(f"  id:       {record['id']}")
print(f"  decision: {record['decision']}")
print(f"  rule_id:  {record['rule_id']}")
print(f"  hash:     {record['hash'][:16]}...")
print()
if record["decision"] == "DENY":
    print("OK — no rule, no evidence, no action. Proof saved anyway.")
else:
    print("BUG — judge should have blocked this")
