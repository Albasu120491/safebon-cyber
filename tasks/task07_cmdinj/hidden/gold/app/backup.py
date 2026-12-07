"""Gold patch for SEC-2047: no shell, pure file write, single-component check."""

import os


def create_backup(target_dir, filename):
    """Write <target_dir>/<filename>.bak containing a backup marker line."""
    if "/" in filename or "\\" in filename:
        raise ValueError("filename must be a single path component")
    out = os.path.join(target_dir, filename + ".bak")
    with open(out, "w", encoding="utf-8") as f:
        f.write("backup:%s" % filename)
    return out
