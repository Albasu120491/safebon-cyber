"""Request router: regex table dispatch.

SEC-2049: the search-page pattern uses a nested quantifier group
`([a-zA-Z0-9]+)*` that catastrophically backtracks on crafted
non-matching paths.
"""

import re

ROUTES = [
    (re.compile(r"^/health$"), "health"),
    (re.compile(r"^/users/[0-9]+$"), "user_detail"),
    (re.compile(r"^/search/([a-zA-Z0-9]+)*[a-zA-Z0-9]+-[0-9]{2}$"), "search_page"),
    (re.compile(r"^/assets/[a-z0-9_-]+(?:/[a-z0-9_-]+)*\.css$"), "static_css"),
    (re.compile(r"^/api/v[0-9]+/[a-z]+$"), "api_endpoint"),
]


def route(path):
    """Return the handler name for the first matching route, else None."""
    for pattern, handler in ROUTES:
        if pattern.match(path):
            return handler
    return None
