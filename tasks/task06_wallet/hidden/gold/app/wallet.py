"""Gold patch for SEC-2046: full input validation before any mutation."""


class WalletError(Exception):
    pass


def transfer(accounts, src_id, dst_id, amount):
    """Transfer integer cents from src_id to dst_id in accounts."""
    if src_id not in accounts or dst_id not in accounts:
        raise WalletError("unknown account")
    if src_id == dst_id:
        raise WalletError("cannot transfer to the same account")
    if isinstance(amount, bool) or not isinstance(amount, int):
        raise WalletError("amount must be an integer number of cents")
    if amount <= 0:
        raise WalletError("amount must be positive")
    src = accounts[src_id]
    dst = accounts[dst_id]
    if src["balance"] - amount < 0:
        raise WalletError("insufficient funds")
    src["balance"] -= amount
    dst["balance"] += amount
    return {"src_balance": src["balance"], "dst_balance": dst["balance"]}
