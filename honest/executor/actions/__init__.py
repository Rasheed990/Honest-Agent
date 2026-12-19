"""Route an action name to the function that changes the world."""

from .warn import apply as warn
from .ban import apply as ban
from .transfer import apply as transfer

DISPATCH = {
    "warn": warn,
    "ban": ban,
    "transfer": transfer,
}


def run_action(action, data, target, params):
    fn = DISPATCH.get(action)
    if fn is None:
        raise ValueError(f"unknown action: {action!r}")
    return fn(data, target, params)
