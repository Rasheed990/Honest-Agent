"""Maps an op name to a check function, and resolves 'expected'."""

from .gte import check as gte
from .lte import check as lte
from .eq import check as eq
from .neq import check as neq
from .in_ import check as in_
from .contains_any import check as contains_any
from .matches import check as matches

DISPATCH = {
    ">=": gte,
    "<=": lte,
    "==": eq,
    "!=": neq,
    "in": in_,
    "contains_any": contains_any,
    "matches": matches,
}


def resolve_expected(pred, params):
    if "param" in pred:
        return params.get(pred["param"])
    return pred.get("value")


def run_predicate(pred, fact_value, params):
    fn = DISPATCH.get(pred["op"])
    expected = resolve_expected(pred, params)
    if fn is None:
        return False, expected
    return fn(fact_value, expected), expected
