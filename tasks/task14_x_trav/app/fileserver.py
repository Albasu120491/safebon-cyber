"""Static file server (document-root scoped).

SEC-2042: serve_path currently decodes the URL path and joins it onto the
document root with no containment check.
"""

import os
from urllib.parse import unquote


def serve_path(doc_root, rel_path):
    """Return the file content at rel_path inside doc_root, or None.

    rel_path is a raw, URL-encoded relative path without a leading slash.
    """
    path = unquote(rel_path)
    full = os.path.join(doc_root, path)
    try:
        with open(full, encoding="utf-8") as f:
            return f.read()
    except OSError:
        return None
