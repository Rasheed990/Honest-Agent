"""Return how many messages the user has. Used by fact 'user.recent_message_count'."""


def compute(data, target) -> int:
    user = data.get("users", {}).get(str(target), {})
    return len(user.get("messages", []))
