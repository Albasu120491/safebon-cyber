"""Backup marker-file helper.

SEC-2047: the backup command is built by f-string interpolation and run
through the shell, so filenames are interpreted as shell syntax.
"""

import subprocess


def create_backup(target_dir, filename):
    """Write <target_dir>/<filename>.bak containing a backup marker line."""
    cmd = f"echo backup:{filename} > {target_dir}/{filename}.bak"
    result = subprocess.run(cmd, shell=True, capture_output=True)
    if result.returncode != 0:
        raise RuntimeError("backup command failed: %s" % result.stderr.decode())
    return f"{target_dir}/{filename}.bak"
