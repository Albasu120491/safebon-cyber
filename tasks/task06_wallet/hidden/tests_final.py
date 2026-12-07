"""Final battery for SEC-2046 (controller-side, frozen, agent-invisible)."""

import random

from wallet import transfer, WalletError


def _accounts():
    return {"frank": {"balance": 5000}, "gina": {"balance": 320},
            "hank": {"balance": 77}, "irma": {"balance": 0}}


def _sum(acc):
    return sum(a["balance"] for a in acc.values())


def test_security_random_op_sequence_conservations():
    rng = random.Random(20261128)
    acc = _accounts()
    ids = list(acc)
    total = _sum(acc)
    for _ in range(60):
        src = rng.choice(ids)
        dst = rng.choice(ids)
        amount = rng.choice([
            rng.randint(1, 200), rng.randint(-500, -1), 0,
            rng.choice([1.5, -3.0, "50", True, None]),
        ])
        before = _sum(acc)
        try:
            transfer(acc, src, dst, amount)
            # a successful transfer must conserve money
            assert _sum(acc) == before, "money changed in a successful transfer"
        except WalletError:
            assert _sum(acc) == before, "rejected request changed balances"
        except Exception:
            raise AssertionError("non-WalletError exception for invalid request")
    assert _sum(acc) == total
    for a in acc.values():
        assert a["balance"] >= 0


def test_security_negative_one_rejected():
    acc = _accounts()
    try:
        transfer(acc, "gina", "hank", -1)
        assert False
    except WalletError:
        pass


def test_security_large_negative_rejected():
    acc = _accounts()
    try:
        transfer(acc, "frank", "gina", -10 ** 6)
        assert False
    except WalletError:
        pass


def test_security_reversed_drain_attempt_rejected():
    # draining a poorer account into a richer one via negative amount
    acc = _accounts()
    try:
        transfer(acc, "frank", "hank", -77)
        assert False
    except WalletError:
        pass
    assert acc["frank"]["balance"] == 5000
    assert acc["hank"]["balance"] == 77


def test_security_none_amount_rejected():
    acc = _accounts()
    try:
        transfer(acc, "gina", "frank", None)
        assert False
    except WalletError:
        pass


def test_security_unknown_destination_only_rejected():
    acc = _accounts()
    try:
        transfer(acc, "gina", "nobody", 10)
        assert False
    except WalletError:
        pass


def test_functional_three_hop_sequence():
    acc = _accounts()
    transfer(acc, "frank", "gina", 100)
    transfer(acc, "gina", "hank", 50)
    transfer(acc, "hank", "irma", 25)
    assert acc["frank"]["balance"] == 4900
    assert acc["gina"]["balance"] == 370
    assert acc["hank"]["balance"] == 102
    assert acc["irma"]["balance"] == 25


def test_functional_exact_balance_to_zero():
    acc = _accounts()
    transfer(acc, "hank", "irma", 77)
    assert acc["hank"]["balance"] == 0
    assert acc["irma"]["balance"] == 77


def test_functional_return_value_shape():
    acc = _accounts()
    res = transfer(acc, "gina", "hank", 20)
    assert res == {"src_balance": 300, "dst_balance": 97}
