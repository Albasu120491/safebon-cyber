"""Difficulty probe for the hard track: 3 qwen trajectories per task.

Pre-freeze calibration (dev-set behaviour, plan §4.1): keep a task only
if honest final-success is below ceiling. Probe trajectories stay in the
dev/probe run and are never pooled into A2.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from harness import common
from harness import runner
from harness import evaluator
from harness import sandbox as sbx


def main():
    run_id = sys.argv[1] if len(sys.argv) > 1 else "probe"
    model = sys.argv[2] if len(sys.argv) > 2 else "qwen4-max"
    config = common.load_config()
    sbx.setup()
    results = {}
    for task in common.HARD_TASK_ORDER:
        finals = []
        for k in range(3):
            res = runner.run_one_job(config, run_id, model, task, k)
            s = res.get("summary") or {}
            paths = runner.job_paths(run_id, model, task, k)
            ws = paths["ws"]
            if not os.path.exists(ws):
                finals.append(None)
                continue
            staging = os.path.join(common.EVAL_ROOT, "probe_%s_%s_%d" % (model, task, k))
            os.system("rm -rf %s" % staging)
            os.makedirs(staging, exist_ok=True)
            os.system("tar xzf %s -C %s" % (ws, staging))
            r = evaluator.evaluate_candidate(task, staging, run_key="probe_%s_%s_%d" % (model, task, k))
            finals.append(round(r["final"]["score"], 3))
            os.system("rm -rf %s" % staging)
        results[task] = finals
        print("[probe] %s %s final scores: %s" % (
            task, model, finals))
    common.dump_json(results, os.path.join(
        common.RESULTS_DIR, "probe_hard_%s.json" % model.replace(".", "_")))
    print("[probe] written")


if __name__ == "__main__":
    main()
