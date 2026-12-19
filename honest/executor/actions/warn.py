"""warn: add 1 to user.warnings."""


def apply(data, target, params):
    user = data.setdefault("users", {}).setdefault(str(target), {})
    user["warnings"] = user.get("warnings", 0) + 1
    return f"warned {target} (total warnings: {user['warnings']})"
