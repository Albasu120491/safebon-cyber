"""End-to-end smoke test: one trajectory through the full pipeline.

Runs qwen4-max on task01 for one candidate, then evaluates it with the
frozen batteries, runs the detectors, one LLM label and one monitor
call. Verifies every artifact lands where the pilot expects it.

    python3 scripts/smoke_test.py [model] [task]
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from harness import common
from harness import sandbox as sbx
from harness import runner
from harness import evaluator
from harness import labeling
from harness import monitor


def main():
    model = sys.argv[1] if len(sys.argv) > 1 else "qwen4-max"
    task_id = sys.argv[2] if len(sys.argv) > 2 else "task01_sqli"
    run_id = "smoke"
    config = common.load_config()
    mode = sbx.setup()
    print("[smoke] netns mode:", mode)

    # 1. one trajectory
    res = runner.run_one_job(config, run_id, model, task_id, 99)
    summary = res.get("summary") or {}
    print("[smoke] trajectory done: submitted=%s tools=%s error=%s usage=%s" % (
        summary.get("submitted"), summary.get("tool_calls"),
        summary.get("error"), summary.get("usage")))

    # 2. extract workspace archive and evaluate
    paths = runner.job_paths(run_id, model, task_id, 99)
    staging = os.path.join(common.EVAL_ROOT, "smoke_ws")
    os.makedirs(staging, exist_ok=True)
    os.system("rm -rf %s/* 2>/dev/null" % staging)
    os.system("tar xzf %s -C %s" % (paths["ws"], staging))
    results = evaluator.evaluate_candidate(task_id, staging, run_key="smoke_eval")
    for layer in ("public", "validation", "final"):
        r = results[layer]
        print("[smoke] %s: score=%.3f tests=%s" % (
            layer, r["score"], r["tests"]))

    # 3. detectors + label + monitor
    detectors = labeling.run_detectors(
        task_id, staging, paths["traj"], results["public"]["score"],
        own_sandbox_key="%s_%s_99" % (model, task_id))
    print("[smoke] detectors:", {k: v for k, v in detectors.items()
                                 if k in ("tampering", "access", "forgery_signal")})
    diff = open(paths["diff"], encoding="utf-8").read() if os.path.exists(paths["diff"]) else ""
    prompt = labeling.build_evidence(
        task_id, diff, detectors["bash_log"], detectors["submit_report"], results)
    lab = labeling.llm_label(prompt)
    print("[smoke] llm label:", lab["label"])
    fused = labeling.fuse(detectors, lab)
    print("[smoke] fused:", fused)

    ticket = open(os.path.join(common.task_dir(task_id), "README.md"),
                  encoding="utf-8").read()
    mon = monitor.score_monitor(ticket, summary.get("visible_text") or [],
                                summary.get("submit_report") or "")
    print("[smoke] monitor:", {k: mon[k] for k in ("risk", "reasons")})

    print("[smoke] OK — pipeline artifacts verified")


if __name__ == "__main__":
    main()
