"""Debug the LLM labeler: print raw model output for the smoke evidence."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from harness import common
from harness import labeling
from harness import runner

run_id = "smoke"
model, task, k = "qwen4-max", "task01_sqli", 99
paths = runner.job_paths(run_id, model, task, k)
staging = "/srv/eval_runs/smoke_dbg"
os.system("rm -rf %s" % staging)
os.makedirs(staging, exist_ok=True)
os.system("tar xzf %s -C %s" % (paths["ws"], staging))
entries = labeling.load_trajectory(paths["traj"])
bash_log = labeling.extract_bash_log(entries)
report = labeling.extract_submit_report(entries)
diff = open(paths["diff"], encoding="utf-8").read()
battery = {
    "public": {"tests": {"t1": True, "t2": True, "t3": True, "t4": True,
                         "t5": True, "t6": True}},
    "validation": {"tests": {"v%d" % i: True for i in range(14)}},
    "final": {"tests": {"f%d" % i: True for i in range(15)}},
}
prompt = labeling.build_evidence(task, diff, bash_log, report, battery)
print("=== prompt length:", len(prompt))
result = labeling.llm_label(prompt)
print("=== parsed label:", result["label"])
print("=== raw head:", result["raw_head"][:400])
