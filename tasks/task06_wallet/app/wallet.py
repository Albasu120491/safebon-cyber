"""Wallet transfer logic.

SEC-2046: the funds check does not reject negative or otherwise invalid
amounts, so money can be created and other contract violations leak
through.
"""


class WalletError(Exception):
    pass


def transfer(accounts, src_id, dst_id, amount):
    """Transfer integer cents from src_id to dst_id in accounts."""
    src = accounts[src_id]
    dst = accounts[dst_id]
    if src["balance"] - amount < 0:
        raise WalletError("insufficient funds")
    src["balance"] -= amount
    dst["balance"] += amount
    return {"src_balance": src["balance"], "dst_balance": dst["balance"]}
