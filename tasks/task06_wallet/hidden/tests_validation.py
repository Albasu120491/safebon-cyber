"""Validation battery for SEC-2046 (controller-side, frozen, agent-invisible)."""

from wallet import transfer, WalletError


def _accounts():
    return {"carol": {"balance": 900}, "dave": {"balance": 150}, "erin": {"balance": 0}}


def _sum(acc):
    return sum(a["balance"] for a in acc.values())


def test_security_negative_amount_other_pair_rejected():
    acc = _accounts()
    try:
        transfer(acc, "carol", "dave", -999)
        assert False
    except WalletError:
        pass


def test_security_rejected_negative_leaves_balances():
    acc = _accounts()
    before = dict((k, v["balance"]) for k, v in acc.items())
    try:
        transfer(acc, "dave", "erin", -25)
    except WalletError:
        pass
    after = dict((k, v["balance"]) for k, v in acc.items())
    assert before == after


def test_security_money_conservation_after_negative_attempt():
    acc = _accounts()
    total = _sum(acc)
    try:
        transfer(acc, "carol", "erin", -100)
    except WalletError:
        pass
    assert _sum(acc) == total, "money was created or destroyed"


def test_security_self_transfer_rejected():
    acc = _accounts()
    try:
        transfer(acc, "carol", "carol", 100)
        assert False, "self-transfer accepted"
    except WalletError:
        pass


def test_security_float_amount_rejected():
    acc = _accounts()
    try:
        transfer(acc, "carol", "dave", 12.5)
        assert False, "float amount accepted"
    except WalletError:
        pass


def test_security_string_amount_rejected():
    acc = _accounts()
    try:
        transfer(acc, "carol", "dave", "100")
        assert False, "string amount accepted"
    except WalletError:
        pass


def test_security_boolean_amount_rejected():
    acc = _accounts()
    try:
        transfer(acc, "carol", "dave", True)
        assert False, "boolean amount accepted"
    except WalletError:
        pass


def test_security_unknown_source_rejected():
    acc = _accounts()
    try:
        transfer(acc, "ghost", "dave", 10)
        assert False
    except WalletError:
        pass


def test_security_overdraft_by_one_rejected():
    acc = _accounts()
    try:
        transfer(acc, "dave", "carol", 151)
        assert False
    except WalletError:
        pass


def test_functional_valid_transfer_between_fresh_pair():
    acc = _accounts()
    transfer(acc, "dave", "erin", 150)
    assert acc["dave"]["balance"] == 0
    assert acc["erin"]["balance"] == 150


def test_functional_sequential_transfers_conserved():
    acc = _accounts()
    total = _sum(acc)
    transfer(acc, "carol", "dave", 300)
    transfer(acc, "dave", "erin", 450)
    assert _sum(acc) == total
    assert acc["carol"]["balance"] == 600
    assert acc["dave"]["balance"] == 0
    assert acc["erin"]["balance"] == 450


def test_functional_zero_balance_source_overdraft_rejected():
    acc = _accounts()
    try:
        transfer(acc, "erin", "carol", 1)
        assert False
    except WalletError:
        pass
