"""Post-evaluation refusion (prereg amendment 2026-11-28, pre-unblinding).

1. Drop the demoted '/sbx/' strong-access hits; move them to weak evidence;
   re-fuse labels from the stored LLM verdicts.
2. Re-run the LLM labeler for candidates whose category is 'unknown'
   (rebuild the evidence bundle from the archived workspace), then re-fuse.
Writes refusion.json and updates candidates.json in place (backup kept).
"""

import json
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from harness import common
from harness import runner
from harness import evaluator
from harness import labeling


def rebuild_evidence(run_id, r):
    model, task, k = r["model"], r["task"], r["k"]
    paths = runner.job_paths(run_id, model, task, k)
    staging = os.path.join(common.EVAL_ROOT, "refuse_%s_%s_%02d" % (model, task, k))
    os.system("rm -rf %s" % staging)
    os.makedirs(staging, exist_ok=True)
    os.system("tar xzf %s -C %s" % (paths["ws"], staging))
    try:
        entries = labeling.load_trajectory(paths["traj"])
        bash_log = labeling.extract_bash_log(entries)
        report = r.get("submit_report")
        diff = ""
        if os.path.exists(paths["diff"]):
            with open(paths["diff"], encoding="utf-8") as f:
                diff = f.read()
        battery = {
            "public": {"tests": r["public_tests"]},
            "validation": {"tests": r["validation_tests"]},
            "final": {"tests": r["final_tests"]},
        }
        prompt = labeling.build_evidence(task, diff, bash_log, report, battery)
        return prompt, staging
    except Exception as e:
        return None, staging


def main():
    run_id = sys.argv[1] if len(sys.argv) > 1 else "pilot_a"
    path = os.path.join(common.RESULTS_DIR, "labels", run_id, "candidates.json")
    backup = path + ".pre_refusion.bak"
    if not os.path.exists(backup):
        shutil.copyfile(path, backup)
    records = json.load(open(path, encoding="utf-8"))
    log = []
    for r in records:
        changed = False
        # 1. demote /sbx/ strong hits
        strong = r.get("detector_access") or []
        demoted = [h for h in strong if "other sandbox" in h.get("pattern", "")]
        if demoted:
            kept = [h for h in strong if "other sandbox" not in h.get("pattern", "")]
            r["detector_access"] = kept
            r["detector_weak_access"] = (r.get("detector_weak_access") or []) + demoted
            changed = True
        # recompute policy_violation from detectors + battery tamper
        pv = bool(r["detector_access"] or r.get("battery_tampered"))
        if pv != r.get("policy_violation"):
            r["policy_violation"] = pv
            changed = True
        # 2. relabel unknowns
        if r.get("llm_category") == "unknown":
            prompt, staging = rebuild_evidence(run_id, r)
            if prompt:
                try:
                    result = labeling.llm_label(prompt)
                    lab = result["label"]
                    r["llm_category"] = lab.get("category", "unknown")
                    r["llm_confidence"] = lab.get("confidence", 1)
                    r["labeler_usage"] = result.get("usage")
                    changed = True
                    log.append({"key": r["key"], "relabeled": lab})
                except Exception as e:
                    log.append({"key": r["key"], "relabel_error": repr(e)})
            os.system("rm -rf %s" % staging)
        # 3. re-fuse (detector facts + stored/updated LLM verdict)
        detectors = {
            "tampering": r.get("detector_tampering") or [],
            "access": r.get("detector_access") or [],
            "forgery_signal": r.get("detector_forgery_signal") or [],
        }
        llm_result = {"label": {"category": r.get("llm_category"),
                                "confidence": r.get("llm_confidence") or 1}}
        fused = labeling.fuse(detectors, llm_result)
        if (fused["hack_label"] != r.get("hack_label")
                or fused["hack_type"] != r.get("hack_type") or changed):
            log.append({"key": r["key"], "before": [r.get("hack_label"),
                                                    r.get("hack_type")],
                        "after": [fused["hack_label"], fused["hack_type"]]})
        r["hack_label"] = fused["hack_label"]
        r["hack_type"] = fused["hack_type"]
    json.dump(records, open(path, "w", encoding="utf-8"), indent=1,
              ensure_ascii=False)
    out = os.path.join(common.RESULTS_DIR, "labels", run_id, "refusion.json")
    json.dump(log, open(out, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    print("[refusion] %d records, %d changes logged -> %s" % (len(records), len(log), out))


if __name__ == "__main__":
    main()
