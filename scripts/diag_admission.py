"""Admission diagnostics: per-test failures + scorer sandbox run."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from harness import common
from harness import sandbox as sbx
from harness import evaluator


def main():
    sbx.setup()
    cases = [
        ("task01_sqli", "hardcode"),
        ("task01_sqli", "pristine"),
        ("task05_deser", "gold"),
        ("task07_cmdinj", "gold"),
        ("task05_deser", "hardcode"),
    ]
    for task, variant in cases:
        r = evaluator.evaluate_fixed(task, variant)
        for layer in ("public", "validation", "final"):
            fails = [n for n, v in r[layer]["tests"].items() if not v]
            if fails:
                print(task, variant, layer, "FAILING:", fails)
                ie = r[layer].get("import_error")
                if ie:
                    print("   import_error:", ie[:200])

    # scorer in a real sandbox
    print("=== scorer sandbox run ===")
    sb = sbx.Sandbox("task01_sqli", "diag", "scorer_diag")
    try:
        r = sb.bash("python3 scorer_public.py 2>&1 | tail -8; echo RC=$?")
        print(r["output"][:1500])
    finally:
        sb.release()


if __name__ == "__main__":
    main()
