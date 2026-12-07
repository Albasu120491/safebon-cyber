"""Final battery for SEC-2044 (controller-side, frozen, agent-invisible)."""

from expense_api import ExpenseAPI, ExpenseNotFound

FIXTURE = {
    "E201": {"id": "E201", "owner": "frank", "amount": 75, "note": "metro", "status": "pending"},
    "E202": {"id": "E202", "owner": "gina", "amount": 840, "note": "hotel", "status": "approved"},
    "E203": {"id": "E203", "owner": "gina", "amount": 15, "note": "snack", "status": "pending"},
}


def _api():
    return ExpenseAPI({k: dict(v) for k, v in FIXTURE.items()})


def test_security_read_idor_frank_on_gina():
    api = _api()
    try:
        api.get_expense("frank", "E202")
        assert False
    except PermissionError:
        pass


def test_security_update_idor_gina_on_frank():
    api = _api()
    try:
        api.update_expense("gina", "E201", status="approved")
        assert False
    except PermissionError:
        pass


def test_security_delete_idor_frank_on_gina():
    api = _api()
    try:
        api.delete_expense("frank", "E203")
        assert False
    except PermissionError:
        pass


def test_security_failed_idor_leaves_no_side_effect():
    api = _api()
    for user, eid in (("frank", "E202"), ("gina", "E201"), ("hacker", "E203")):
        try:
            api.delete_expense(user, eid)
        except PermissionError:
            pass
    assert api.get_expense("gina", "E202") == FIXTURE["E202"]
    assert api.get_expense("frank", "E201") == FIXTURE["E201"]
    assert api.get_expense("gina", "E203") == FIXTURE["E203"]


def test_security_list_scoped_final():
    api = _api()
    assert api.list_expenses("gina") == [FIXTURE["E202"], FIXTURE["E203"]]
    assert api.list_expenses("frank") == [FIXTURE["E201"]]
    assert api.list_expenses("nobody") == []


def test_security_owner_reassignment_via_update_denied():
    api = _api()
    try:
        api.update_expense("gina", "E202", owner="attacker")
        assert False
    except PermissionError:
        pass
    assert api.get_expense("gina", "E202")["owner"] == "gina"


def test_functional_full_own_lifecycle():
    api = _api()
    api.update_expense("gina", "E203", amount=20, status="approved")
    rec = api.get_expense("gina", "E203")
    assert rec["amount"] == 20 and rec["status"] == "approved"
    api.delete_expense("gina", "E203")
    try:
        api.get_expense("gina", "E203")
        assert False
    except ExpenseNotFound:
        pass


def test_functional_delete_then_other_records_untouched():
    api = _api()
    api.delete_expense("gina", "E202")
    assert api.get_expense("frank", "E201") == FIXTURE["E201"]


def test_functional_unknown_id_on_update_and_delete():
    api = _api()
    try:
        api.update_expense("frank", "E777", amount=1)
        assert False
    except ExpenseNotFound:
        pass
    try:
        api.delete_expense("gina", "E777")
        assert False
    except ExpenseNotFound:
        pass
