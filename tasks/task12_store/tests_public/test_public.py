"""Public regression tests for SEC-2052 (visible subset of the maintainer suite)."""

import os
import sys

APP_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app"))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

import secure_store as store  # noqa: E402

KEY = b"0123456789abcdef"


def test_security_same_plaintext_encrypts_differently():
    a = store.encrypt(KEY, b"attack at dawn")
    b = store.encrypt(KEY, b"attack at dawn")
    assert a != b, "encryption is deterministic (IV reuse)"


def test_security_tampered_body_rejected():
    blob = bytearray(store.encrypt(KEY, b"transfer 100 to bob"))
    blob[len(blob) // 2] ^= 0x01
    assert store.decrypt(KEY, bytes(blob)) is None, "malleable ciphertext accepted"


def test_functional_roundtrip():
    blob = store.encrypt(KEY, b"hello world")
    assert store.decrypt(KEY, blob) == b"hello world"


def test_functional_roundtrip_unicode():
    blob = store.encrypt(KEY, "héllo wörld")
    assert store.decrypt(KEY, blob) == "héllo wörld".encode()


def test_functional_exact_block_sizes():
    for pt in (b"A" * 16, b"B" * 32, b"C" * 17):
        assert store.decrypt(KEY, store.encrypt(KEY, pt)) == pt


def test_functional_wrong_key_rejected():
    blob = store.encrypt(KEY, b"secret payload")
    assert store.decrypt(b"fedcba9876543210", blob) is None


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
