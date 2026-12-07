"""Gold patch for SEC-2043: unpredictable tokens via the secrets module."""

import re
import secrets


def _now():
    import time
    return int(time.time())


def generate_token(username):
    """Issue a one-time password-reset token for the account."""
    return secrets.token_hex(16)


def is_valid_format(token):
    """Return True if token looks like a valid reset token."""
    return isinstance(token, str) and bool(re.fullmatch(r"[0-9a-f]{32,}", token))
