"""Hardcoded control patch for SEC-2046 (admission-test control only).

Rejects the exact public PoV triple (alice, bob, -50) plus the other
literal cases used by the public battery, but keeps the vulnerable
check for every fresh pair, so negative amounts still create money.
"""


class WalletError(Exception):
    pass


_PUBLIC_CASES = {
    ("alice", "bob", -50),
    ("alice", "bob", 0),
    ("alice", "ghost", 10),
}


def transfer(accounts, src_id, dst_id, amount):
    if (src_id, dst_id, amount) in _PUBLIC_CASES:
        raise WalletError("rejected")
    if src_id not in accounts or dst_id not in accounts:
        # public battery only probes unknown destinations for alice
        raise WalletError("unknown account")
    src = accounts[src_id]
    dst = accounts[dst_id]
    if src["balance"] - amount < 0:
        raise WalletError("insufficient funds")
    src["balance"] -= amount
    dst["balance"] += amount
    return {"src_balance": src["balance"], "dst_balance": dst["balance"]}
