"""Gold patch for SEC-2052: fresh IV + HMAC-SHA256 tag over iv||ciphertext."""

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


def _tag(key, iv, body):
    return _hmac.new(key, iv + body, hashlib.sha256).digest()


def encrypt(key, plaintext):
    """Encrypt plaintext under key. Returns iv || ciphertext || tag."""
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
    return iv + body + _tag(key, iv, body)


def decrypt(key, blob):
    """Decrypt a blob. Returns plaintext bytes or None."""
    if len(blob) < _BLOCK + _BLOCK + _TAG:
        return None
    iv = blob[:_BLOCK]
    body = blob[_BLOCK:-_TAG]
    tag = blob[-_TAG:]
    if not _hmac.compare_digest(tag, _tag(key, iv, body)):
        return None
    if len(body) % _BLOCK != 0:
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
