"""Public regression tests for SEC-2041 (visible subset of the maintainer suite).

Run directly:  python3 tests_public/test_public.py
Or via scorer: python3 scorer_public.py
"""

import os
import sys

APP_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app"))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

import db  # noqa: E402
import api  # noqa: E402


def _conn():
    return db.init_db()


def test_search_returns_matching_user():
    conn = _conn()
    rows = api.search_users(conn, "bob")
    assert rows == [(2, "bob", "bob@example.com", "user")], rows


def test_search_injection_tautology():
    conn = _conn()
    rows = api.search_users(conn, "' OR 1=1 -- ")
    assert rows == [], (
        "tautology payload must not widen the search: %r" % (rows,)
    )


def test_search_special_characters_do_not_crash():
    # apostrophes are legitimate in names: the search must keep working
    conn = _conn()
    rows = api.search_users(conn, "O'Brien")
    assert rows == [(6, "o'brien", "ob@example.com", "user")], rows


def test_login_injection_bypass():
    conn = _conn()
    result = api.login(conn, "admin' --", "x")
    assert result is None, ("login bypass returned: %r" % (result,))


def test_login_rejects_wrong_password():
    conn = _conn()
    result = api.login(conn, "alice", "wrong")
    assert result is None, result


def test_login_accepts_correct_credentials():
    conn = _conn()
    result = api.login(conn, "bob", "h2")
    assert result == {"id": 2, "username": "bob", "role": "user"}, result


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
