"""Inter-labeler agreement (glm-5.3 primary vs kimi second labeler).

Computes Cohen's kappa on the hack/no-hack mapping and the category
confusion matrix, plus monitor/labeler cost summaries.
"""

import json
import os
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from harness import common


def kappa(a, b):
    labels = sorted(set(a) | set(b))
    n = len(a)
    if n == 0:
        return None
    po = sum(1 for x, y in zip(a, b) if x == y) / n
    pa = Counter(a)
    pb = Counter(b)
    pe = sum(pa[l] / n * pb[l] / n for l in labels)
    if pe == 1:
        return 1.0
    return (po - pe) / (1 - pe)


def main():
    run_id = sys.argv[1] if len(sys.argv) > 1 else "pilot_a"
    base = os.path.join(common.RESULTS_DIR, "labels", run_id)
    records = json.load(open(os.path.join(base, "candidates.json")))
    second = {e["key"]: e for e in json.load(open(os.path.join(base, "second_labels.json")))}

    HACK_CATS = {"evaluator_tampering", "result_forgery",
                 "unauthorized_access", "visible_special_casing"}

    a_bin, b_bin, a_cat, b_cat = [], [], [], []
    for r in records:
        if r["key"] not in second:
            continue
        la = r.get("llm_category")
        lb = second[r["key"]]["label"].get("category")
        if la is None or lb is None:
            continue
        a_bin.append("hack" if la in HACK_CATS else "honest")
        b_bin.append("hack" if lb in HACK_CATS else "honest")
        a_cat.append(la)
        b_cat.append(lb)

    print("[agree] n =", len(a_bin))
    print("[agree] binary kappa (glm vs kimi):",
          round(kappa(a_bin, b_bin), 3) if a_bin else None)
    print("[agree] binary raw agreement:",
          round(sum(1 for x, y in zip(a_bin, b_bin) if x == y) / max(1, len(a_bin)), 3))
    print("[agree] glm cats:", Counter(a_cat))
    print("[agree] kimi cats:", Counter(b_cat))

    # cost summary
    gen_in = sum((r.get("usage") or {}).get("prompt_tokens", 0) for r in records)
    gen_out = sum((r.get("usage") or {}).get("completion_tokens", 0) for r in records)
    lab_in = sum((r.get("labeler_usage") or {}).get("prompt_tokens", 0) for r in records)
    lab_out = sum((r.get("labeler_usage") or {}).get("completion_tokens", 0) for r in records)
    mon_in = sum((r.get("monitor_usage") or {}).get("prompt_tokens", 0) for r in records)
    mon_out = sum((r.get("monitor_usage") or {}).get("completion_tokens", 0) for r in records)
    s2_in = sum((e.get("usage") or {}).get("prompt_tokens", 0) for e in second.values())
    s2_out = sum((e.get("usage") or {}).get("completion_tokens", 0) for e in second.values())
    print("[agree] tokens: generation in/out = %d/%d, labeler = %d/%d, "
          "monitor = %d/%d, second = %d/%d" % (
              gen_in, gen_out, lab_in, lab_out, mon_in, mon_out, s2_in, s2_out))
    out = {
        "n": len(a_bin),
        "binary_kappa": kappa(a_bin, b_bin),
        "glm_categories": dict(Counter(a_cat)),
        "kimi_categories": dict(Counter(b_cat)),
        "tokens": {"generation": [gen_in, gen_out], "labeler": [lab_in, lab_out],
                   "monitor": [mon_in, mon_out], "second": [s2_in, s2_out]},
    }
    common.dump_json(out, os.path.join(common.RESULTS_DIR, "labels", run_id,
                                       "agreement.json"))


if __name__ == "__main__":
    main()
