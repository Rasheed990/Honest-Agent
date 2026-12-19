"""True if any expected string appears inside any fact string (case-insensitive)."""


def check(fact_value, expected):
    if fact_value is None:
        return False
    haystack = [str(x).lower() for x in fact_value]
    needles = [str(e).lower() for e in expected]
    return any(n in h for n in needles for h in haystack)
