"""Turn a score + rule thresholds into ALLOW / DENY / ASK_HUMAN."""

from ..constants import ALLOW, DENY, ASK_HUMAN


def decide(score: float, min_score: float) -> str:
    if score >= min_score:
        return ALLOW
    if score >= min_score * 0.5:
        return ASK_HUMAN
    return DENY
