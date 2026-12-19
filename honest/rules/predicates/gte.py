"""Greater-than-or-equal predicate."""


def check(fact_value, expected):
    return fact_value is not None and fact_value >= expected
