"""ASK_HUMAN: ask the callback. If there is no callback, default to DENY.

The default of no human is DENY — never "assume yes"."""

from ..constants import ALLOW, DENY


def escalate(ask_human, proposal, score, evidence):
    if ask_human is None:
        return DENY, False
    approved = bool(ask_human(proposal, score, evidence))
    return (ALLOW if approved else DENY), approved
