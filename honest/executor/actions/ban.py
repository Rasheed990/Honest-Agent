"""ban: set user.banned = True."""


def apply(data, target, params):
    user = data.setdefault("users", {}).setdefault(str(target), {})
    user["banned"] = True
    return f"banned {target}"
