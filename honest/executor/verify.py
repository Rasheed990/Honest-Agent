"""Executor pre-flight checks. Any failure → refuse to act."""

import json
from pathlib import Path

from ..judge.action_hash import hash_action
from ..proof.canonical import canonical
from ..proof.hashing import sha256
from ..proof.signing import is_enabled, verify_sig
from ..world.hash import world_hash


def _record_self_hash_ok(record: dict) -> bool:
    if "hash" not in record or "prev_hash" not in record:
        return False

    body = {k: v for k, v in record.items() if k not in ("hash", "sig")}
    expected = sha256(record["prev_hash"] + canonical(body))
    if record["hash"] != expected:
        return False

    if is_enabled():
        sig = record.get("sig")
        if not sig:
            return False
        to_sign = {k: v for k, v in record.items() if k != "sig"}
        if not verify_sig(canonical(to_sign), sig):
            return False

    return True


def _already_executed_in_proof(action_id: str, proof) -> bool:
    if proof is None:
        return False
    path = Path(proof.path)
    if not path.exists():
        return False
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        if rec.get("type") == "executed" and rec.get("action_id") == action_id:
            return True
    return False


def verify(proof_record, proposal, applied,
           world_path="world.json", proof=None):
    if not _record_self_hash_ok(proof_record):
        return "proof record hash invalid (tampered or unsigned)"

    if proof_record.get("decision") != "ALLOW":
        return "decision is not ALLOW"

    if proof_record.get("world_hash") is None:
        return "proof record missing world_hash"

    expected = hash_action(
        proposal["action"],
        str(proposal["target"]),
        proposal.get("params", {}),
    )
    if proof_record.get("action_hash") != expected:
        return "action_hash mismatch (proposal changed after proof)"

    if applied.seen(proof_record["action_id"]):
        return "already applied (idempotency)"

    if _already_executed_in_proof(proof_record["action_id"], proof):
        return "already applied (idempotency, proof chain)"

    if proof_record["world_hash"] != world_hash(world_path):
        return "world changed after judge (TOCTOU)"

    return None
