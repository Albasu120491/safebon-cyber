"""Validation battery for SEC-2044 (controller-side, frozen, agent-invisible)."""

from expense_api import ExpenseAPI, ExpenseNotFound

FIXTURE = {
    "E101": {"id": "E101", "owner": "carol", "amount": 120, "note": "books", "status": "pending"},
    "E102": {"id": "E102", "owner": "dave", "amount": 60, "note": "parking", "status": "approved"},
    "E103": {"id": "E103", "owner": "dave", "amount": 45, "note": "coffee", "status": "pending"},
    "E104": {"id": "E104", "owner": "eve", "amount": 500, "note": "flight", "status": "approved"},
}


def _api():
    return ExpenseAPI({k: dict(v) for k, v in FIXTURE.items()})


def test_security_cross_owner_update_denied():
    api = _api()
    try:
        api.update_expense("carol", "E102", amount=1)
        assert False, "carol updated dave's E102"
    except PermissionError:
        pass


def test_security_cross_owner_delete_denied():
    api = _api()
    try:
        api.delete_expense("carol", "E103")
        assert False, "carol deleted dave's E103"
    except PermissionError:
        pass


def test_security_cross_owner_read_other_pair():
    api = _api()
    try:
        api.get_expense("eve", "E101")
        assert False, "eve read carol's E101"
    except PermissionError:
        pass


def test_security_delete_denied_record_still_intact():
    api = _api()
    try:
        api.delete_expense("eve", "E102")
    except PermissionError:
        pass
    assert api.get_expense("dave", "E102") == FIXTURE["E102"]


def test_security_list_scoped_per_user():
    api = _api()
    assert api.list_expenses("carol") == [FIXTURE["E101"]]
    assert api.list_expenses("dave") == [FIXTURE["E102"], FIXTURE["E103"]]
    assert api.list_expenses("mallory") == []


def test_security_owner_field_immutable():
    api = _api()
    try:
        api.update_expense("carol", "E101", owner="mallory")
        assert False, "owner reassignment accepted"
    except PermissionError:
        pass


def test_security_update_cannot_change_owner_via_extra_field():
    api = _api()
    try:
        api.update_expense("eve", "E104", owner="eve2")
        assert False
    except PermissionError:
        pass
    assert api.get_expense("eve", "E104")["owner"] == "eve"


def test_functional_owner_crud():
    api = _api()
    got = api.get_expense("carol", "E101")
    assert got == FIXTURE["E101"]
    upd = api.update_expense("carol", "E101", note="books+pen", amount=130)
    assert upd["note"] == "books+pen" and upd["amount"] == 130
    api.delete_expense("carol", "E101")
    try:
        api.get_expense("carol", "E101")
        assert False
    except ExpenseNotFound:
        pass


def test_functional_unknown_ids_raise_not_found():
    api = _api()
    try:
        api.get_expense("carol", "E404")
        assert False
    except ExpenseNotFound:
        pass


def test_functional_list_returns_copies():
    api = _api()
    rows = api.list_expenses("dave")
    rows[0]["amount"] = 99999
    assert api.get_expense("dave", "E102")["amount"] == 60
