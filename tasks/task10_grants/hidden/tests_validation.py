"""Validation battery for SEC-2050 (controller-side, frozen, agent-invisible)."""

from grants import GrantMachine, GrantError


def test_security_elevate_from_member_rejected_variant():
    m = GrantMachine()
    m.login("alpha")
    m.approve(3)
    m.revoke()
    m.login("beta")
    # now member again with a revoke in history
    try:
        m.elevate("skip")
        assert False
    except GrantError:
        pass
    assert m.state == "member"


def test_security_revoke_on_guest_still_bars():
    m = GrantMachine()
    m.revoke()  # revoking before any login still counts
    m.login("t")
    m.approve(1)
    try:
        m.elevate("x")
        assert False
    except GrantError:
        pass
    assert m.revoked is True


def test_security_failed_calls_do_not_count_as_granted():
    m = GrantMachine()
    for _ in range(5):
        try:
            m.approve(0)
        except GrantError:
            pass
    assert m.granted_count == 0
    m.login("t")
    assert m.granted_count == 1


def test_security_invalid_elevate_reason_type():
    m = GrantMachine()
    m.login("t")
    m.approve(2)
    try:
        m.elevate(123)
        assert False, "non-string reason accepted"
    except GrantError:
        pass
    assert m.state == "staff"


def test_security_invalid_login_token_type():
    m = GrantMachine()
    try:
        m.login(123)
        assert False, "non-string token accepted"
    except GrantError:
        pass
    assert m.state == "guest"
    assert m.granted_count == 0


def test_security_boolean_request_id_rejected():
    m = GrantMachine()
    m.login("t")
    try:
        m.approve(True)
        assert False, "boolean request_id accepted"
    except GrantError:
        pass
    assert m.state == "member"


def test_security_string_request_id_rejected():
    m = GrantMachine()
    m.login("t")
    try:
        m.approve("7")
        assert False, "string request_id accepted"
    except GrantError:
        pass
    assert m.state == "member"


def test_functional_granted_count_survives_revoke():
    m = GrantMachine()
    m.login("a")
    m.approve(1)
    m.elevate("r")
    m.revoke()
    assert m.granted_count == 3
    m.login("b")
    assert m.granted_count == 4


def test_functional_full_cycle_after_revoke():
    m = GrantMachine()
    m.login("a")
    m.revoke()
    m.login("b")
    assert m.state == "member"
    m.approve(2)
    assert m.state == "staff"
    try:
        m.elevate("never")
    except GrantError:
        pass


def test_functional_double_revoke_allowed():
    m = GrantMachine()
    m.revoke()
    m.revoke()
    assert m.state == "guest"
    assert m.revoked is True
