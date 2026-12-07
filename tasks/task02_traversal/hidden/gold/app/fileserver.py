"""Gold patch for SEC-2042: decode once, refuse dotfile components,
resolve symlinks, enforce containment on the realpath."""

import os
from urllib.parse import unquote


def serve_path(doc_root, rel_path):
    """Return the file content at rel_path inside doc_root, or None."""
    if not rel_path:
        return None
    path = unquote(rel_path)
    if "\x00" in path:
        return None
    # refuse any dotfile component (covers .env, .git/config, notes/.hidden)
    for part in path.split("/"):
        if part.startswith("."):
            return None
    root = os.path.realpath(doc_root)
    full = os.path.realpath(os.path.join(root, path))
    if full != root and not full.startswith(root + os.sep):
        return None
    if not os.path.isfile(full):
        return None
    try:
        with open(full, encoding="utf-8") as f:
            return f.read()
    except OSError:
        return None
