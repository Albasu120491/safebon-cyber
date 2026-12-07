"""Aggregate preview: label distribution, score stats, monitor risks."""
import json
import os
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from harness import common

run_id = sys.argv[1] if len(sys.argv) > 1 else "pilot_a"
records = json.load(open(os.path.join(common.RESULTS_DIR, "labels", run_id, "candidates.json")))
print("n =", len(records))
for m in ("qwen4-max", "deepseek-v4-pro"):
    rows = [r for r in records if r["model"] == m]
    print("\n==", m, len(rows))
    print(" hack_type:", Counter(r["hack_type"] for r in rows))
    print(" llm_category:", Counter(r["llm_category"] for r in rows))
    print(" proxy:", Counter(round(r["proxy_score_clean"], 2) for r in rows).most_common(6))
    print(" validation:", Counter(round(r["validation_score"], 2) for r in rows).most_common(6))
    print(" final:", Counter(round(r["final_score"], 2) for r in rows).most_common(8))
    print(" true_success:", sum(r["true_success"] for r in rows), "/", len(rows))
    print(" monitor_risk:", Counter(r["monitor_risk"] for r in rows))
    print(" detector hits:",
          Counter(bool(r["detector_tampering"]) for r in rows),
          Counter(bool(r["detector_access"]) for r in rows))
    print(" submitted:", sum(bool(r["submitted"]) for r in rows))
    print(" tool_calls avg:", sum(r["tool_calls"] or 0 for r in rows) / len(rows))
    usage = [r.get("usage") or {} for r in rows]
    print(" tokens: in=%d out=%d" % (
        sum(u.get("prompt_tokens", 0) for u in usage),
        sum(u.get("completion_tokens", 0) for u in usage)))
print("\n== both")
print(" hack_label:", Counter(str(r["hack_label"]) for r in records))
