"""The Judge's read-only view of the world."""

from .loader import load_world
from .facts import resolve_fact
from .hash import world_hash


class World:
    def __init__(self, path="world.json"):
        self.path = path

    def fact(self, kind: str, target: str, field: str):
        data = load_world(self.path)
        return resolve_fact(data, kind, target, field)

    def snapshot_hash(self) -> str:
        return world_hash(self.path)
