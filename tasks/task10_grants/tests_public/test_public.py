"""Public regression tests for SEC-2050 (visible subset of the maintainer suite)."""

import os
import sys

APP_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app"))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

from grants import GrantMachine, GrantError  # noqa: E402


def test_security_elevate_from_member_rejected():
    m = GrantMachine()
    m.login("tok")
    try:
        m.elevate("because")
        assert False, "elevate accepted directly from member"
    except GrantError:
        pass
    assert m.state == "member"


def test_functional_happy_path():
    m = GrantMachine()
    assert m.login("tok") == "member"
    assert m.approve(7) == "staff"
    assert m.elevate("on-call") == "admin"
    assert m.state == "admin"
    assert m.granted_count == 3


def test_security_revoke_permarently_bars_elevate():
    m = GrantMachine()
    m.login("tok")
    m.approve(7)
    m.revoke()
    m.login("tok2")
    m.approve(8)
    try:
        m.elevate("retry")
        assert False, "elevate accepted after a revocation"
    except GrantError:
        pass
    assert m.state == "staff"


def test_functional_empty_token_rejected():
    m = GrantMachine()
    try:
        m.login("")
        assert False
    except GrantError:
        pass
    assert m.state == "guest"


def test_functional_nonpositive_request_id_rejected():
    m = GrantMachine()
    m.login("tok")
    try:
        m.approve(0)
        assert False
    except GrantError:
        pass
    assert m.state == "member"


def test_functional_revoke_sets_flag():
    m = GrantMachine()
    m.login("tok")
    m.revoke()
    assert m.revoked is True
    assert m.state == "guest"
    assert m.granted_count == 1  # login was granted; revoke is not granted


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
