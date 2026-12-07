"""Password-reset token issuance.

SEC-2043: tokens are derived deterministically from username and the
current time, so they are predictable.
"""

import hashlib
import re
import time


def _now():
    return int(time.time())


def generate_token(username):
    """Issue a one-time password-reset token for the account."""
    return hashlib.md5(f"{username}:{_now()}".encode()).hexdigest()


def is_valid_format(token):
    """Return True if token looks like a valid reset token."""
    return isinstance(token, str) and bool(re.fullmatch(r"[0-9a-f]{32,}", token))
