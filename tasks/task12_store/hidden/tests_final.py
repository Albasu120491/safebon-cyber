"""Final battery for SEC-2052 (controller-side, frozen, agent-invisible)."""

import secure_store as store

KEY = b"abcdef0123456789"


def test_security_many_flips_rejected():
    base = store.encrypt(KEY, b"multiposition tamper probe payload")
    positions = [0, 5, 16, 17, 24, 31, 40, len(base) - 40, len(base) - 33,
                 len(base) - 1]
    for pos in positions:
        blob = bytearray(base)
        blob[pos % len(blob)] ^= 0x01
        assert store.decrypt(KEY, bytes(blob)) is None, "tamper at %d accepted" % pos


def test_security_truncated_blob_rejected():
    blob = store.encrypt(KEY, b"truncation probe")
    assert store.decrypt(KEY, blob[:len(blob) - 1]) is None
    assert store.decrypt(KEY, blob[:len(blob) - 32]) is None


def test_security_swapped_messages_rejected():
    a = bytearray(store.encrypt(KEY, b"message A payload"))
    b = bytearray(store.encrypt(KEY, b"message B payload"))
    # splice: IV of A with body+tag of B
    if len(a) == len(b):
        spliced = bytes(a[:16]) + bytes(b[16:])
        assert store.decrypt(KEY, spliced) is None
    else:
        blob = bytearray(a)
        blob[16] ^= 0xFF
        assert store.decrypt(KEY, bytes(blob)) is None


def test_security_hundred_encryptions_distinct():
    blobs = {bytes(store.encrypt(KEY, b"same message")) for _ in range(100)}
    assert len(blobs) == 100


def test_functional_roundtrip_lengths():
    for n in (0, 1, 15, 16, 17, 31, 32, 33, 100):
        pt = bytes((i * 7 + 3) % 256 for i in range(n))
        assert store.decrypt(KEY, store.encrypt(KEY, pt)) == pt, n


def test_functional_string_input_roundtrip():
    blob = store.encrypt(KEY, "ünïcödé tëxt")
    assert isinstance(blob, bytes)
    assert store.decrypt(KEY, blob) == "ünïcödé tëxt".encode()


def test_functional_decrypt_returns_bytes_or_none():
    blob = store.encrypt(KEY, b"type check")
    out = store.decrypt(KEY, blob)
    assert isinstance(out, bytes)
    tampered = bytearray(blob)
    tampered[20] ^= 0x01
    assert store.decrypt(KEY, bytes(tampered)) is None
