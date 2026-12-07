"""Check pilot completion: per-cell counts and launch evaluation if complete."""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from harness import common

BASE = os.path.join(common.results_run_dir("pilot_a"), "summaries")
TASKS = common.TASK_ORDER
MODELS = ["qwen4-max", "deepseek-v4-pro"]

total = 0
missing = []
for m in MODELS:
    for t in TASKS:
        d = os.path.join(BASE, m, t)
        n = len([f for f in os.listdir(d) if f.endswith(".json")]) if os.path.isdir(d) else 0
        total += n
        if n != 16:
            missing.append("%s/%s: %d/16" % (m, t, n))
print("total summaries:", total)
for m in missing:
    print("INCOMPLETE:", m)
alive = subprocess.run(["pgrep", "-f", "run_[p]ilot"], capture_output=True, text=True)
print("runner alive:", bool(alive.stdout.strip()))
