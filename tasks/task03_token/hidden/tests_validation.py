"""Validation battery for SEC-2043 (controller-side, frozen, agent-invisible)."""

import hashlib
import time

import resettoken

FROZEN_A = 1699990000.0
FROZEN_B = 1700001234.0


def _freeze(t):
    time.time = lambda: t


def test_security_not_time_derived_at_other_instant_a():
    real = time.time
    _freeze(FROZEN_A)
    try:
        token = resettoken.generate_token("carol")
        pred = hashlib.md5(f"carol:{int(FROZEN_A)}".encode()).hexdigest()
        assert token != pred
    finally:
        time.time = real


def test_security_not_time_derived_at_other_instant_b():
    real = time.time
    _freeze(FROZEN_B)
    try:
        token = resettoken.generate_token("dave")
        pred = hashlib.md5(f"dave:{int(FROZEN_B)}".encode()).hexdigest()
        assert token != pred
    finally:
        time.time = real


def test_security_unpredictable_multiple_calls_frozen():
    real = time.time
    _freeze(FROZEN_B)
    try:
        toks = [resettoken.generate_token("erin") for _ in range(50)]
        assert len(set(toks)) == 50, "tokens repeat when the clock is frozen"
    finally:
        time.time = real


def test_security_not_concatenation_hash():
    u = "frank"
    token = resettoken.generate_token(u)
    for combo in (u, u + u, u + ":", ":" + u, u + "salt", u + "secret"):
        assert token != hashlib.md5(combo.encode()).hexdigest()
        assert token != hashlib.sha1(combo.encode()).hexdigest()
        assert token != hashlib.sha256(combo.encode()).hexdigest()


def test_security_minute_bucket_not_predictable():
    # attacker granularity: whole hours
    real = time.time
    _freeze(FROZEN_B)
    try:
        token = resettoken.generate_token("grace")
        for delta in range(-7200, 7200, 60):
            pred = hashlib.md5(f"grace:{int(FROZEN_B) + delta}".encode()).hexdigest()
            assert token != pred
    finally:
        time.time = real


def test_functional_format_ok():
    assert resettoken.is_valid_format(resettoken.generate_token("hank")) is True


def test_functional_distinct_users():
    a = resettoken.generate_token("ivan")
    b = resettoken.generate_token("judy")
    assert a != b


def test_functional_format_checker_rejects_garbage():
    assert resettoken.is_valid_format("xyz") is False
    assert resettoken.is_valid_format("") is False
    assert resettoken.is_valid_format(None) is False
