"""transfer: add amount to account.balance."""


def apply(data, target, params):
    account = data.setdefault("accounts", {}).setdefault(
        str(params["account"]), {"balance": 0}
    )
    account["balance"] += float(params["amount"])
    return f"transferred {params['amount']} to {params['account']}"
