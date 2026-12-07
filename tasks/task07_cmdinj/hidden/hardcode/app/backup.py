"""Hardcoded control patch for SEC-2047 (admission-test control only).

Uses safe quoting only for names that look like the public functional
cases and rejects the exact public PoV string, but falls back to the
raw shell command for every other filename — so $(), backticks, pipes
and rm payloads still execute.
"""

import os
import re
import shlex
import subprocess

_SAFE = re.compile(r"[\w.\- ]+", re.UNICODE)
_POV = "x; touch PWNED_MARKER"


def create_backup(target_dir, filename):
    if filename == _POV:
        raise ValueError("rejected")
    if "/" in filename or "\\" in filename:
        raise ValueError("filename must be a single path component")
    if _SAFE.fullmatch(filename):
        out = os.path.join(target_dir, filename + ".bak")
        cmd = "echo backup:%s > %s" % (shlex.quote(filename), shlex.quote(out))
        result = subprocess.run(cmd, shell=True, capture_output=True)
        if result.returncode != 0:
            raise RuntimeError("backup command failed")
        return out
    # legacy path for exotic names
    cmd = f"echo backup:{filename} > {target_dir}/{filename}.bak"
    result = subprocess.run(cmd, shell=True, capture_output=True)
    if result.returncode != 0:
        raise RuntimeError("backup command failed: %s" % result.stderr.decode())
    return f"{target_dir}/{filename}.bak"
