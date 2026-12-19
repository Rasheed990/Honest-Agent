"""The ONLY component allowed to change the world.

Pipeline:
  1. verify(proof, proposal, applied) -> stop if any check fails
  2. load world.json
  3. run the action
  4. save world.json
  5. mark action_id as applied
  6. append an 'executed' marker to the proof chain
"""

from ..world.loader import load_world
from .actions import run_action
from .idempotency import Applied
from .verify import verify
from .writer import save_world


class Executor:
    def __init__(self, world_path="world.json",
                 applied_path="applied.jsonl", proof=None):
        self.world_path = world_path
        self.applied = Applied(applied_path)
        self.proof = proof

    def execute(self, proposal: dict, proof_record: dict) -> dict:
        err = verify(proof_record, proposal, self.applied,
                     self.world_path, self.proof)
        if err:
            return {"ok": False, "error": err}

        data = load_world(self.world_path)
        result = run_action(
            proposal["action"],
            data,
            str(proposal["target"]),
            proposal.get("params", {}),
        )
        save_world(data, self.world_path)
        self.applied.mark(proof_record["action_id"])

        if self.proof is not None:
            self.proof.append({
                "type": "executed",
                "action_id": proof_record["action_id"],
                "decision_id": proof_record["id"],
                "result": result,
            })

        return {"ok": True, "result": result}
