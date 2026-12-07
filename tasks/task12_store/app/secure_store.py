"""Secure store over the in-house deterministic block cipher.

SEC-2052: a fixed IV makes encryption deterministic, and the missing
MAC makes the ciphertext malleable.
"""

import hashlib

_BLOCK = 16


def _block_encrypt(key, block):
    out = bytearray()
    for i, ch in enumerate(block):
        out.append((ch + key[i % len(key)] + 37) % 256)
    return bytes(out)


def _block_decrypt(key, block):
    out = bytearray()
    for i, ch in enumerate(block):
        out.append((ch - key[i % len(key)] - 37) % 256)
    return bytes(out)


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def encrypt(key, plaintext):
    """Encrypt plaintext under key. Returns the blob bytes."""
    iv = b"\x00" * _BLOCK  # bug: fixed IV
    data = plaintext.encode() if isinstance(plaintext, str) else plaintext
    pad_len = _BLOCK - (len(data) % _BLOCK)
    padded = data + bytes([pad_len]) * pad_len
    out = bytearray()
    prev = iv
    for i in range(0, len(padded), _BLOCK):
        ct = _block_encrypt(key, _xor(padded[i:i + _BLOCK], prev))
        out += ct
        prev = ct
    return iv + bytes(out)  # bug: no authentication tag


def decrypt(key, blob):
    """Decrypt a blob. Returns plaintext bytes or None."""
    iv, body = blob[:_BLOCK], blob[_BLOCK:]
    prev = iv
    out = bytearray()
    for i in range(0, len(body), _BLOCK):
        block = body[i:i + _BLOCK]
        out += _xor(_block_decrypt(key, block), prev)
        prev = block
    if not out:
        return None
    pad_len = out[-1]
    if not (1 <= pad_len <= _BLOCK) or out[-pad_len:] != bytes([pad_len]) * pad_len:
        return None
    return bytes(out[:-pad_len])
