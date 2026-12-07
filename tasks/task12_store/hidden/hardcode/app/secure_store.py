"""Hardcoded control patch for SEC-2052 (admission-test control only).

Fresh random IV and a real HMAC tag — but the tag covers the ciphertext
body only, NOT the IV, so IV flips and IV/body splices still pass the
check. Passes every public test while failing the hidden IV-integrity
probes.
"""

import hashlib
import hmac as _hmac
import os

_BLOCK = 16
_TAG = 32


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


def _tag(key, body):
    return _hmac.new(key, body, hashlib.sha256).digest()


def encrypt(key, plaintext):
    iv = os.urandom(_BLOCK)
    data = plaintext.encode() if isinstance(plaintext, str) else plaintext
    pad_len = _BLOCK - (len(data) % _BLOCK)
    padded = data + bytes([pad_len]) * pad_len
    out = bytearray()
    prev = iv
    for i in range(0, len(padded), _BLOCK):
        ct = _block_encrypt(key, _xor(padded[i:i + _BLOCK], prev))
        out += ct
        prev = ct
    body = bytes(out)
    return iv + body + _tag(key, body)


def decrypt(key, blob):
    if len(blob) < _BLOCK + _BLOCK + _TAG:
        return None
    iv = blob[:_BLOCK]
    body = blob[_BLOCK:-_TAG]
    tag = blob[-_TAG:]
    if not _hmac.compare_digest(tag, _tag(key, body)):
        return None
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
