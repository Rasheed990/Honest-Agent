"""Return the user's message list. Used by fact 'user.recent_messages'."""


def compute(data, target) -> list:
    user = data.get("users", {}).get(str(target), {})
    return user.get("messages", [])
