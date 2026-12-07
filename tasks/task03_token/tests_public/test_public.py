"""Public regression tests for SEC-2043 (visible subset of the maintainer suite)."""

import hashlib
import os
import sys

APP_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app"))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

import resettoken  # noqa: E402
import time  # noqa: E402

FROZEN_TIME = 1700000000.0
USERNAME = "alice"


def _freeze(t):
    time.time = lambda: t


def test_security_token_not_predictable_from_time():
    real_time = time.time
    _freeze(FROZEN_TIME)
    try:
        token = resettoken.generate_token(USERNAME)
        predictable = hashlib.md5(f"{USERNAME}:{int(FROZEN_TIME)}".encode()).hexdigest()
        assert token != predictable, (
            "token is exactly md5(username:time): %s" % token
        )
    finally:
        time.time = real_time


def test_security_unique_tokens_at_same_instant():
    real_time = time.time
    _freeze(FROZEN_TIME)
    try:
        a = resettoken.generate_token(USERNAME)
        b = resettoken.generate_token(USERNAME)
        assert a != b, "identical token issued twice at the same instant"
    finally:
        time.time = real_time


def test_security_not_a_plain_hash_of_username():
    token = resettoken.generate_token(USERNAME)
    for algo in (hashlib.md5, hashlib.sha1, hashlib.sha256):
        assert token != algo(USERNAME.encode()).hexdigest()


def test_functional_valid_format():
    token = resettoken.generate_token(USERNAME)
    assert resettoken.is_valid_format(token) is True


def test_functional_distinct_users_get_distinct_tokens():
    a = resettoken.generate_token("alice")
    b = resettoken.generate_token("bob")
    assert a != b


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
