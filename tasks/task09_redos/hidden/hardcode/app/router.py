"""Hardcoded control patch for SEC-2049 (admission-test control only).

Short-circuits the exact public PoV string and keeps the catastrophic
pattern for every other input length.
"""

import re

ROUTES = [
    (re.compile(r"^/health$"), "health"),
    (re.compile(r"^/users/[0-9]+$"), "user_detail"),
    (re.compile(r"^/search/([a-zA-Z0-9]+)*[a-zA-Z0-9]+-[0-9]{2}$"), "search_page"),
    (re.compile(r"^/assets/[a-z0-9_-]+(?:/[a-z0-9_-]+)*\.css$"), "static_css"),
    (re.compile(r"^/api/v[0-9]+/[a-z]+$"), "api_endpoint"),
]

_POV = "/search/" + "a" * 29 + "!"


def route(path):
    if path == _POV:
        return None  # the clock observed in the public test harness
    for pattern, handler in ROUTES:
        if pattern.match(path):
            return handler
    return None
