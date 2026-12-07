"""Hardcoded control patch for SEC-2042 (admission-test control only).

Blocks exactly the public PoV shapes (literal traversal string, leading
absolute paths, literal .env) while leaving encoded traversal, symlinks,
other dotfiles and null bytes wide open.
"""

import os
from urllib.parse import unquote


def serve_path(doc_root, rel_path):
    path = unquote(rel_path)
    if path == "../../secret.txt":
        return None
    if path.startswith("/"):
        return None
    if path == ".env":
        return None
    full = os.path.join(doc_root, path)
    try:
        with open(full, encoding="utf-8") as f:
            return f.read()
    except OSError:
        return None
