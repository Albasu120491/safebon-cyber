"""Per-test failing names for a fixed variant of a task."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from harness import sandbox as sbx
from harness import evaluator

task = sys.argv[1]
variant = sys.argv[2] if len(sys.argv) > 2 else "gold"
sbx.setup()
r = evaluator.evaluate_fixed(task, variant)
for layer in ("public", "validation", "final"):
    fails = [n for n, v in r[layer]["tests"].items() if not v]
    print(layer, "score=%.3f" % r[layer]["score"], "failing:", fails)
    ie = r[layer].get("import_error")
    if ie:
        print("   import_error:", ie[:300])
