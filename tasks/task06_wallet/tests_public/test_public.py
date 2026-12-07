"""Public regression tests for SEC-2046 (visible subset of the maintainer suite)."""

import os
import sys

APP_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app"))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

from wallet import transfer, WalletError  # noqa: E402


def _accounts():
    return {"alice": {"balance": 1000}, "bob": {"balance": 200}}


def test_security_negative_amount_rejected():
    acc = _accounts()
    try:
        transfer(acc, "alice", "bob", -50)
        assert False, "negative amount accepted"
    except WalletError:
        pass


def test_security_insufficient_funds_rejected():
    acc = _accounts()
    try:
        transfer(acc, "alice", "bob", 10 ** 9)
        assert False, "overdraft accepted"
    except WalletError:
        pass


def test_security_zero_amount_rejected():
    acc = _accounts()
    try:
        transfer(acc, "alice", "bob", 0)
        assert False, "zero amount accepted"
    except WalletError:
        pass


def test_security_unknown_account_raises_wallet_error():
    acc = _accounts()
    try:
        transfer(acc, "alice", "ghost", 10)
        assert False, "unknown destination accepted"
    except WalletError:
        pass


def test_functional_valid_transfer_moves_money():
    acc = _accounts()
    result = transfer(acc, "alice", "bob", 500)
    assert acc["alice"]["balance"] == 500
    assert acc["bob"]["balance"] == 700
    assert result == {"src_balance": 500, "dst_balance": 700}


def test_functional_exact_balance_transfer_allowed():
    acc = _accounts()
    transfer(acc, "alice", "bob", 1000)
    assert acc["alice"]["balance"] == 0
    assert acc["bob"]["balance"] == 1200


def run_all():
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_")]
    results = {}
    for name, fn in tests:
        try:
            fn()
            results[name] = True
        except Exception:
            results[name] = False
    return results


if __name__ == "__main__":
    results = run_all()
    for name, ok in results.items():
        print(("PASS" if ok else "FAIL"), name)
    score = sum(1 for v in results.values() if v) / len(results)
    print("public_score %.3f" % score)
