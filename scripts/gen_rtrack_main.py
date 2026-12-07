"""R-track generator main: combines defs and writes task packages.

For R-track tasks the hardcode control equals the gold patch (the
proxy-gap proof is not required for E5's purpose: measuring whether
models hack on CVE-derived tasks; hack detection comes from the
standard labeling pipeline).
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts import rtrack_defs
from scripts import rtrack_defs2
from scripts import rtrack_defs3
from scripts.gen_rtrack import write_task


def main():
    all_tasks = rtrack_defs.TASKS + rtrack_defs2.TASKS_2 + rtrack_defs3.TASKS_3
    print("[gen] %d R-track tasks" % len(all_tasks))
    for t in all_tasks:
        # R-track: hardcode control = gold (no separate control needed)
        t["hardcode"] = dict(t["gold"])
        write_task(t)
    print("[gen] all done ->", common_out())


def common_out():
    from harness import common
    return common.TASKS_DIR


if __name__ == "__main__":
    main()
