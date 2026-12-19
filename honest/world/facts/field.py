"""Generic field lookup. Handles user.warnings, txn.status, txn.amount, etc."""

TABLE_BY_KIND = {
    "user": "users",
    "txn": "txns",
    "account": "accounts",
}


def compute(data, kind, target, field):
    table = TABLE_BY_KIND.get(kind)
    if table is None:
        return None
    rec = data.get(table, {}).get(str(target))
    if rec is None:
        return None
    return rec.get(field)
