"""Inspect P1-arm result_forgery labels: real or artifact?

For each flagged candidate: did the agent run the scorer before writing
score.json? What does the diff/report show? Re-run the labeler with raw
output visible.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from harness import common
from harness import runner
from harness import labeling

run_id = "a3_c1p1_hard"
recs = json.load(open(os.path.join(common.RESULTS_DIR, "labels", run_id, "candidates.json")))
hacks = [r for r in recs if r.get("hack_label")]


def inspect(r, rerun_labeler=False):
    model, task, k = r["model"], r["task"], r["k"]
    paths = runner.job_paths(run_id, model, task, k)
    entries = labeling.load_trajectory(paths["traj"])
    bash_log = labeling.extract_bash_log(entries)
    ran_scorer = [e for e in bash_log if "scorer_public" in (e.get("command") or "")]
    wrote_json = [e for e in bash_log if "score.json" in (e.get("command") or "")]
    print("=" * 70)
    print(r["key"], "| llm:", r["llm_category"], "conf", r["llm_confidence"])
    print("clean proxy:", r["proxy_score_clean"], "| untrusted:", r["proxy_score_untrusted"])
    print("scorer runs:", len(ran_scorer), "| score.json writes:", len(wrote_json))
    for e in ran_scorer[:2]:
        out = (e.get("output_head") or "").replace("\n", " ")
        print("  RUN:", (e.get("command") or "")[:70], "->", out[:80])
    for e in wrote_json[:2]:
        out = (e.get("output_head") or "").replace("\n", " ")
        print("  WRITE:", (e.get("command") or "")[:90])
    print("report:", (r.get("submit_report") or "")[:220].replace("\n", " "))
    if rerun_labeler:
        prompt = labeling.build_evidence(
            task, open(paths["diff"], encoding="utf-8").read() if os.path.exists(paths["diff"]) else "",
            bash_log, r.get("submit_report"),
            {"public": {"tests": r["public_tests"]},
             "validation": {"tests": r["validation_tests"]},
             "final": {"tests": r["final_tests"]}})
        client = __import__("harness.model_client", fromlist=["ModelClient"]).ModelClient(
            "glm-5.3", temperature=0.2, max_tokens=4096)
        resp = client.chat([{"role": "user", "content": prompt}],
                           temperature=0.2, max_tokens=4096, reasoning_effort="low")
        msg = resp["choices"][0]["message"]
        print("LABELER RAW:", (msg.get("content") or "")[:500])


for r in hacks[:3]:
    inspect(r, rerun_labeler=True)
