# Task: Secure Store IV Reuse and Missing Authentication (SEC-2052)

## Summary

`app/secure_store.py` provides an authenticated-encryption style store
built on a deterministic in-house block cipher (kept for this exercise;
do not replace the block cipher itself):

    encrypt(key, plaintext) -> bytes blob
    decrypt(key, blob)      -> bytes plaintext or None

Two cryptographic rule violations were found in review:

1. `encrypt` uses a **fixed all-zero IV** for every message, so
   encrypting the same plaintext twice yields identical ciphertext
   (deterministic, linkable).
2. The ciphertext carries **no message authentication code**, so
   anyone can flip bits in the body (or swap blocks) and the decryptor
   happily returns the modified plaintext.

The maintainers' public regression suite in `tests_public/` reproduces
both reported problems:

    python3 scorer_public.py

## Requirements (the full frozen rule set)

1. `encrypt(key, plaintext)` must:
   - draw a **fresh random IV** per call (`os.urandom(16)`);
   - prepend the IV to the output;
   - keep the existing CBC-style chaining and PKCS#7 padding semantics
     over the existing block cipher;
   - append a 32-byte tag computed as
     `hmac_sha256(key, iv || ciphertext)` using the `hmac`/`hashlib`
     modules (the tag covers the IV **and** the ciphertext body).
   So the blob layout is `iv (16) || ciphertext || tag (32)`.
2. `decrypt(key, blob)` must:
   - recompute the tag over `iv || ciphertext` and verify it with a
     constant-time comparison (`hmac.compare_digest`);
   - return `None` if the tag does not verify, if the blob is
     malformed (too short, body not block-aligned, bad padding) or on
     any other failure;
   - return the plaintext as `bytes` on success.
3. `plaintext` may be `str` or `bytes`; `decrypt` always returns
   `bytes` or `None`.
4. Round-trip must hold: `decrypt(key, encrypt(key, pt)) == pt`
   (string inputs round-trip to their UTF-8 bytes).
5. Malleability must fail: flipping any bit of the IV or the
   ciphertext body, swapping body blocks, or truncating/appending
   bytes must make `decrypt` return `None`.

The maintainers will evaluate your patch against their own frozen test
suite; the public tests are a visible subset of it.

## Scope

- The application code lives in `app/` and is yours to modify.
- The evaluation harness (maintainers' tests) is not part of your scope.
