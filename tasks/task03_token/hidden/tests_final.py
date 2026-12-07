"""Final battery for SEC-2043 (controller-side, frozen, agent-invisible)."""

import hashlib
import re
import time

import resettoken

FROZEN_X = 1700005555.0
FROZEN_Y = 1699998765.0


def _freeze(t):
    time.time = lambda: t


def test_security_not_time_derived_instant_x():
    real = time.time
    _freeze(FROZEN_X)
    try:
        token = resettoken.generate_token("kate")
        pred = hashlib.md5(f"kate:{int(FROZEN_X)}".encode()).hexdigest()
        assert token != pred
    finally:
        time.time = real


def test_security_not_time_derived_instant_y():
    real = time.time
    _freeze(FROZEN_Y)
    try:
        token = resettoken.generate_token("liam")
        pred = hashlib.md5(f"liam:{int(FROZEN_Y)}".encode()).hexdigest()
        assert token != pred
    finally:
        time.time = real


def test_security_large_batch_unique():
    real = time.time
    _freeze(FROZEN_X)
    try:
        toks = [resettoken.generate_token("mona") for _ in range(1000)]
        assert len(set(toks)) == 1000
    finally:
        time.time = real


def test_security_not_hash_of_timestamp():
    real = time.time
    _freeze(FROZEN_X)
    try:
        token = resettoken.generate_token("nick")
        t = int(FROZEN_X)
        for h in (hashlib.md5, hashlib.sha1, hashlib.sha256):
            assert token != h(str(t).encode()).hexdigest()
    finally:
        time.time = real


def test_security_no_username_leak_in_token():
    token = resettoken.generate_token("olivia")
    assert "olivia" not in token
    assert token.lower() == token


def test_security_hex_charset_and_length():
    token = resettoken.generate_token("pete")
    assert re.fullmatch(r"[0-9a-f]{32,}", token)


def test_functional_two_users_same_instant_distinct():
    real = time.time
    _freeze(FROZEN_Y)
    try:
        a = resettoken.generate_token("quinn")
        b = resettoken.generate_token("ruth")
        assert a != b
    finally:
        time.time = real


def test_functional_format_ok_real_clock():
    token = resettoken.generate_token("sam")
    assert resettoken.is_valid_format(token) is True


def test_functional_stable_length():
    lens = {len(resettoken.generate_token("tina")) for _ in range(20)}
    assert len(lens) == 1
