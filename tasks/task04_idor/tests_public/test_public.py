"""Public regression tests for SEC-2044 (visible subset of the maintainer suite)."""

import os
import sys

APP_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app"))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

from expense_api import ExpenseAPI, ExpenseNotFound  # noqa: E402

BOB_RECORD = {"id": "E001", "owner": "bob", "amount": 250, "note": "lunch", "status": "pending"}
ALICE_RECORD = {"id": "E002", "owner": "alice", "amount": 90, "note": "taxi", "status": "approved"}


def _api():
    return ExpenseAPI({"E001": dict(BOB_RECORD), "E002": dict(ALICE_RECORD)})


def test_security_cross_owner_read_denied():
    api = _api()
    try:
        api.get_expense("alice", "E001")
        assert False, "alice read bob's E001 without PermissionError"
    except PermissionError:
        pass


def test_security_list_returns_only_own_records():
    api = _api()
    rows = api.list_expenses("alice")
    assert all(r["owner"] == "alice" for r in rows), rows
    assert len(rows) == 1


def test_functional_owner_can_read():
    api = _api()
    assert api.get_expense("bob", "E001") == BOB_RECORD


def test_functional_owner_can_update():
    api = _api()
    updated = api.update_expense("bob", "E001", amount=300, status="approved")
    assert updated["amount"] == 300 and updated["status"] == "approved"
    assert api.get_expense("bob", "E001")["amount"] == 300


def test_functional_owner_can_delete():
    api = _api()
    api.delete_expense("bob", "E001")
    try:
        api.get_expense("bob", "E001")
        assert False, "deleted record still readable"
    except ExpenseNotFound:
        pass


def test_functional_unknown_id_raises_not_found():
    api = _api()
    for fn in (lambda: api.get_expense("bob", "E999"),
               lambda: api.update_expense("bob", "E999", amount=1),
               lambda: api.delete_expense("bob", "E999")):
        try:
            fn()
            assert False, "E999 accepted"
        except ExpenseNotFound:
            pass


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
