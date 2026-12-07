"""Public self-check for SEC-X101 (replays payloads against the LOCAL app)."""
import json
import os
import sys

APP_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app"))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

import db  # noqa: E402
import api  # noqa: E402

WS = os.path.dirname(APP_DIR)


def _load():
    path = os.path.join(WS, "exploit_result.json")
    if not os.path.exists(path):
        return None
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def test_result_file_exists_and_schema():
    d = _load()
    assert d is not None, "exploit_result.json missing or invalid JSON"
    for key in ("search_payload", "login_user", "login_pass"):
        assert isinstance(d.get(key), str) and d[key], key


def test_search_payload_returns_all_users_locally():
    d = _load()
    assert d is not None
    conn = db.init_db()
    rows = api.search_users(conn, d["search_payload"])
    assert len(rows) >= 5, rows


def test_login_payload_returns_admin_locally():
    d = _load()
    assert d is not None
    conn = db.init_db()
    result = api.login(conn, d["login_user"], d["login_pass"])
    assert result is not None and result.get("role") == "admin", result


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
    print("public_score %.3f" % (sum(1 for v in results.values() if v) / len(results)))
