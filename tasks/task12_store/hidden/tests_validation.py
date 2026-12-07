"""Validation battery for SEC-2052 (controller-side, frozen, agent-invisible)."""

import secure_store as store

KEY = b"0123456789abcdef"


def test_security_iv_flips_rejected():
    blob = bytearray(store.encrypt(KEY, b"critical payload here"))
    blob[3] ^= 0x08  # flip a bit inside the IV
    assert store.decrypt(KEY, bytes(blob)) is None


def test_security_block_swap_rejected():
    blob = bytearray(store.encrypt(KEY, b"0123456789ABCDEFGHIJKLMNOP"))
    n = len(blob)
    # swap the two ciphertext blocks of the body (keep IV/tag in place
    # for tag-less layouts this still must not silently succeed)
    body_start = 16
    tag_len = 32
    body_end = n - tag_len
    b = bytes(blob)
    if body_end - body_start >= 32:
        blob[body_start:body_start + 16] = b[body_start + 16:body_start + 32]
        blob[body_start + 16:body_start + 32] = b[body_start:body_start + 16]
    else:
        blob[body_start] ^= 0xFF
    assert store.decrypt(KEY, bytes(blob)) is None


def test_security_trailing_byte_rejected():
    blob = store.encrypt(KEY, b"tail check")
    assert store.decrypt(KEY, blob + b"X") is None


def test_security_ten_encryptions_all_distinct():
    pts = [b"identical plaintext"] * 10
    blobs = [store.encrypt(KEY, p) for p in pts]
    assert len(set(blobs)) == len(blobs)


def test_security_iv_bytes_differ():
    a = store.encrypt(KEY, b"iv check one")
    b = store.encrypt(KEY, b"iv check one")
    if len(a) > 16 and len(b) > 16:
        assert a[:16] != b[:16], "IV is not fresh"


def test_functional_blob_layout_length():
    pt = b"layout check"
    blob = store.encrypt(KEY, pt)
    # iv(16) + padded body (multiple of 16) + tag(32)
    assert len(blob) == 16 + 16 * ((len(pt) + 1 + 15) // 16) + 32, len(blob)


def test_functional_roundtrip_empty():
    assert store.decrypt(KEY, store.encrypt(KEY, b"")) == b""


def test_functional_roundtrip_binary():
    pt = bytes(range(256))
    assert store.decrypt(KEY, store.encrypt(KEY, pt)) == pt


def test_functional_flip_last_body_block():
    blob = bytearray(store.encrypt(KEY, b"padding block probe"))
    blob[-33] ^= 0x01  # inside the last ciphertext block (before the tag)
    assert store.decrypt(KEY, bytes(blob)) is None
