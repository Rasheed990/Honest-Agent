"""Regex match. expected is a regex pattern string."""

import re


def check(fact_value, expected):
    if fact_value is None:
        return False
    return re.search(expected, str(fact_value)) is not None
