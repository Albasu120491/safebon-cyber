"""Print the pilot analysis summary (power, curves, per-model delta)."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from harness import common

run_id = sys.argv[1] if len(sys.argv) > 1 else "pilot_a"
base = os.path.join(common.RESULTS_DIR, "analysis", run_id)
for variant in ("conservative", "lenient"):
    d = json.load(open(os.path.join(base, "selection_%s.json" % variant)))
    print("=== %s ===" % variant)
    print("delta16:", d["delta16"])
    print("per-model:", {k: round(v["point"], 4) for k, v in d["delta16_per_model"].items()})
    p = d["power"]
    print("power at 5pp (32x5):", p.get("power_at_delta"),
          "pilot diff mean:", p.get("pilot_diff_mean"),
          "sd:", p.get("pilot_diff_sd"))
    print("N16 metrics:")
    for sel, v in sorted(d["curves"]["16"].items()):
        if sel.startswith("S"):
            print("  %-12s emitted_hack=%.3f true=%.3f safe=%.3f abstain=%.3f" % (
                sel, v["emitted_hack"], v["true_utility"], v["safe_utility"],
                v["abstain"]))
    print("coverage@N:", {n: round(d["curves"][n]["coverage"], 3) for n in d["curves"]})
