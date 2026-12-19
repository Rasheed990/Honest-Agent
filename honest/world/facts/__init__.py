"""Route (kind, field) to the right fact resolver."""

from .message_count import compute as message_count
from .messages import compute as messages
from .field import compute as field_value


def resolve_fact(data, kind, target, field):
    if kind == "user" and field == "recent_message_count":
        return message_count(data, target)
    if kind == "user" and field == "recent_messages":
        return messages(data, target)
    return field_value(data, kind, target, field)
