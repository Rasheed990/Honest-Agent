"""Turn passed/total weights into a score in [0.0, 1.0]."""


def compute_score(passed: float, total: float) -> float:
    if total <= 0:
        return 0.0
    return round(passed / total, 3)
