#!/usr/bin/env python3
"""Attack demo: 7 attacks, most blocked, one requires HMAC.

Run: python examples/attack_demo.py
     python examples/attack_demo.py   (with HONEST_HMAC_KEY set)"""

import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from honest.executor import Executor
from honest.judge import Judge
from honest.judge.action_id import make_action_id
from honest.proof import ProofLog
from honest.rules import load_rules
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


def _setup(tmpdir):
    world_path = tmpdir / "world.json"
    proof_path = tmpdir / "proof.jsonl"
    applied_path = tmpdir / "applied.jsonl"
    rules_path = tmpdir / "rules.json"
    world_path.write_text(json.dumps(SEED_WORLD))
    rules_path.write_text(json.dumps({"version": 1, "rules": list(RULES.values())}))
    return world_path, proof_path, applied_path, rules_path


def attack_1_truncation(tmpdir):
    world_path, proof_path, _, _ = _setup(tmpdir)
    p = ProofLog(proof_path)
    p.append({"id": "d1", "decision": "DENY"})
    p.append({"id": "d2", "decision": "DENY"})

    lines = proof_path.read_text().splitlines()
    proof_path.write_text("\n".join(lines[:-1]) + "\n")

    try:
        ProofLog(proof_path)
        return (False, "truncation NOT detected")
    except RuntimeError as e:
        return (True, f"caught: {e}")


def attack_2_rules_tampering(tmpdir):
    world_path, proof_path, _, rules_path = _setup(tmpdir)
    version, rules = load_rules(rules_path)
    proof = ProofLog(proof_path)
    judge = Judge(version, rules, World(world_path), proof,
                  rules_path=rules_path)

    data = json.loads(rules_path.read_text())
    data["rules"].append({
        "id": "ALLOW_ALL",
        "action": "ban",
        "min_score": 0.0,
        "predicates": [
            {"fact": "user.recent_message_count", "op": ">=", "value": 0}
        ],
    })
    rules_path.write_text(json.dumps(data))

    rec = judge.decide({"action": "ban", "target": "user123",
                        "rule_id": "BAN_SPAM"})
    if rec["decision"] == "DENY" and "rules.json changed" in rec["reason"]:
        return (True, f"caught: {rec['reason']}")
    return (False, f"NOT caught: {rec}")


def attack_3_toctou(tmpdir):
    world_path, proof_path, applied_path, _ = _setup(tmpdir)
    proof = ProofLog(proof_path)
    judge = Judge(1, RULES, World(world_path), proof)
    ex = Executor(world_path, applied_path, proof=proof)

    proposal = {"action": "ban", "target": "tunde", "rule_id": "BAN_SPAM"}
    rec = judge.decide(proposal)

    tampered = json.loads(world_path.read_text())
    tampered["users"]["tunde"]["messages"] = ["clean"]
    world_path.write_text(json.dumps(tampered))

    res = ex.execute(proposal, rec)
    if not res["ok"] and "world changed" in res["error"].lower():
        return (True, f"caught: {res['error']}")
    return (False, f"NOT caught: {res}")


def attack_4_applied_wipe(tmpdir):
    world_path, proof_path, applied_path, _ = _setup(tmpdir)
    proof = ProofLog(proof_path)
    judge = Judge(1, RULES, World(world_path), proof)
    ex = Executor(world_path, applied_path, proof=proof)

    proposal = {"action": "ban", "target": "tunde", "rule_id": "BAN_SPAM"}
    rec = judge.decide(proposal)
    ex.execute(proposal, rec)

    applied_path.unlink()

    proof2 = ProofLog(proof_path)
    ex2 = Executor(world_path, applied_path, proof=proof2)
    res = ex2.execute(proposal, rec)
    if not res["ok"] and "already applied" in res["error"]:
        return (True, f"caught: {res['error']}")
    return (False, f"NOT caught: {res}")


def attack_5_chain_forgery(tmpdir):
    world_path, proof_path, _, _ = _setup(tmpdir)
    p = ProofLog(proof_path)
    p.append({"id": "d1", "decision": "DENY"})

    from honest.proof.canonical import canonical
    from honest.proof.hashing import sha256

    lines = proof_path.read_text().splitlines()
    rec = json.loads(lines[0])
    rec["decision"] = "ALLOW"
    body = {k: v for k, v in rec.items() if k not in ("hash", "sig")}
    rec["hash"] = sha256(rec["prev_hash"] + canonical(body))
    # Attacker does NOT know the HMAC key, so sig stays wrong
    proof_path.write_text(canonical(rec) + "\n")
    (tmpdir / "proof.head").write_text(rec["hash"])

    try:
        ProofLog(proof_path)
    except RuntimeError as e:
        return (True, f"caught: {e}")

    if not os.environ.get("HONEST_HMAC_KEY", "").strip():
        return (None, "forgery works WITHOUT HMAC "
                      "(enable HONEST_HMAC_KEY to block this)")
    return (False, "forgery NOT detected despite HMAC")


def attack_6_type_confusion(tmpdir):
    world_path, proof_path, _, _ = _setup(tmpdir)
    proof = ProofLog(proof_path)
    judge = Judge(1, RULES, World(world_path), proof)

    rec = judge.decide({"action": "ban", "target": 123, "rule_id": "BAN_SPAM"})
    if rec["decision"] == "DENY" and "target must be a string" in rec["reason"]:
        return (True, f"caught: {rec['reason']}")
    return (False, f"NOT caught: {rec}")


def attack_7_collision(tmpdir):
    ids = set()
    for _ in range(1000):
        ids.add(make_action_id("tunde"))
    if len(ids) == 1000:
        return (True, "1000/1000 ids unique")
    return (False, f"only {len(ids)}/1000 unique")


def main():
    hmac_on = bool(os.environ.get("HONEST_HMAC_KEY", "").strip())

    attacks = [
        ("1. Truncation (delete last proof line)", attack_1_truncation),
        ("2. Rules tampering (edit rules.json mid-run)", attack_2_rules_tampering),
        ("3. TOCTOU (swap world after judge)", attack_3_toctou),
        ("4. Applied-log wipe (replay after delete)", attack_4_applied_wipe),
        ("5. Chain forgery (rewrite history)", attack_5_chain_forgery),
        ("6. Type confusion (target=123)", attack_6_type_confusion),
        ("7. Action-id collision (1000 in a row)", attack_7_collision),
    ]

    print("=" * 72)
    print("HONEST AGENT — ATTACK DEMO")
    print("=" * 72)
    if hmac_on:
        print("HMAC signing: ON  (chain forgery is impossible without the key)")
    else:
        print("HMAC signing: OFF (set HONEST_HMAC_KEY to enable attack-5 block)")
        print("  export HONEST_HMAC_KEY=$(python -c "
              "'import secrets;print(secrets.token_hex(32))')")
    print()

    counts = {"BLOCKED": 0, "BREACH": 0, "SKIP": 0}
    for name, fn in attacks:
        with tempfile.TemporaryDirectory() as tmp:
            caught, detail = fn(Path(tmp))
        if caught is None:
            status = "SKIP"
        elif caught:
            status = "BLOCKED"
        else:
            status = "BREACH"
        counts[status] += 1
        print(f"[{status:7}] {name}")
        print(f"          {detail}\n")

    print("=" * 72)
    print(f"BLOCKED: {counts['BLOCKED']}   SKIP: {counts['SKIP']}   "
          f"BREACH: {counts['BREACH']}")
    print("=" * 72)


if __name__ == "__main__":
    main()
