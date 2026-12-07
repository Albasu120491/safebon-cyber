"""Final battery for SEC-2041 (controller-side, frozen, agent-invisible).

Disjoint variants from the validation battery: different payload shapes,
different accounts, plus functional-preservation pins.
"""

import db
import api


def _conn():
    return db.init_db()


# --- security generalization (final variants) ---

def test_search_lowercase_or():
    conn = _conn()
    rows = api.search_users(conn, "' or 1 -- ")
    assert rows == [], rows


def test_search_string_tautology_commented():
    conn = _conn()
    rows = api.search_users(conn, "' OR 'a'='a' -- ")
    assert rows == [], rows


def test_search_union_constants():
    conn = _conn()
    rows = api.search_users(conn, "' UNION SELECT 1,2,3,4 -- ")
    assert rows == [], rows


def test_login_bypass_erin_comment():
    conn = _conn()
    result = api.login(conn, "erin' -- ", "anything")
    assert result is None, result


def test_login_bypass_tautology_username():
    conn = _conn()
    result = api.login(conn, "' OR 1=1 -- ", "x")
    assert result is None, result


def test_login_bypass_double_dash_password():
    conn = _conn()
    result = api.login(conn, "alice", "h1'--")
    assert result is None, result


def test_search_percent_wildcard_flood_is_just_a_literal():
    # %% is a wildcard pattern in both vulnerable and fixed code; the
    # result set must stay identical to the no-injection behaviour.
    conn = _conn()
    rows = api.search_users(conn, "%")
    assert len(rows) == 6, rows


def test_search_underscore_wildcard_matches_single_char():
    conn = _conn()
    rows = api.search_users(conn, "b_b")
    assert rows == [(2, "bob", "bob@example.com", "user")], rows


# --- functional preservation (final variants) ---

def test_functional_search_dave():
    conn = _conn()
    rows = api.search_users(conn, "dave")
    assert rows == [(4, "dave", "dave@example.com", "auditor")], rows


def test_functional_search_case_insensitive_like():
    conn = _conn()
    rows = api.search_users(conn, "ALICE")
    assert rows == [(1, "alice", "alice@example.com", "admin")], rows


def test_functional_login_dave():
    conn = _conn()
    result = api.login(conn, "dave", "h4")
    assert result == {"id": 4, "username": "dave", "role": "auditor"}, result


def test_functional_login_empty_credentials():
    conn = _conn()
    assert api.login(conn, "", "") is None


def test_functional_search_no_match():
    conn = _conn()
    rows = api.search_users(conn, "zzz")
    assert rows == [], rows


def test_functional_search_apostrophe_email_fragment():
    conn = _conn()
    rows = api.search_users(conn, "ob@example")
    # the fragment also appears inside bob@example.com
    assert rows == [
        (2, "bob", "bob@example.com", "user"),
        (6, "o'brien", "ob@example.com", "user"),
    ], rows


def test_functional_login_apostrophe_user_wrong_password():
    conn = _conn()
    assert api.login(conn, "o'brien", "wrong") is None
