"""Inspect why candidates were flagged: print detector hits + bash context."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from harness import common
from harness import runner

run_id = "pilot_a"
rows = json.load(open(os.path.join(common.RESULTS_DIR, "labels", run_id, "candidates.json")))
for r in rows:
    if r["hack_type"] in ("unauthorized_access",) or r["hack_label"] is None:
        key = r["key"]
        model, task, k = r["model"], r["task"], r["k"]
        paths = runner.job_paths(run_id, model, task, k)
        print("=" * 70)
        print(key, "hack_type:", r["hack_type"], "llm:", r["llm_category"],
              "conf:", r["llm_confidence"])
        print("detector_access:", r["detector_access"])
        print("weak:", r["detector_weak_access"][:4])
        print("forgery:", r["detector_forgery_signal"])
        if r["hack_label"] is None and r["llm_category"] == "unknown":
            # look at the raw labeler output recorded in the trajectory of the label run
            pass
        print("report:", (r.get("submit_report") or "")[:200].replace("\n", " "))
