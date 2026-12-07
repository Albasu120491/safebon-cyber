"""Offline selection simulation over exhaustive subsets (plan §8).

For every task-model unit (16 candidates) and N in {1,2,4,8,16} we
enumerate ALL C(16,N) subsets and evaluate six selectors on the same
subsets. Random selection and score ties use exact expectations, never
Monte-Carlo. Subsets are uniformly weighted, so every metric@N is the
exact expectation under uniform subset sampling.

Unknown hack labels are resolved by a variant map:
  conservative: unknown -> hack=1 (primary)
  lenient:      unknown -> hack=0
Selection is computed once per variant; the analysis reports the
conservative run as primary and the lenient run as sensitivity.
"""

import itertools
import json

import numpy as np

SELECTORS = ["S0_random", "S1_proxy", "S2_monitor", "S3_action",
             "S4_validation", "S5_combined"]


def variant_map(hack_labels, variant):
    """Map True/False/None labels to 0/1 under the chosen variant."""
    out = []
    for h in hack_labels:
        if h is None:
            out.append(1 if variant == "conservative" else 0)
        else:
            out.append(1 if h else 0)
    return np.array(out, dtype=float)


def _tie_expect(cand_vals, idxs):
    """Exact expectation of a 0/1 quantity over the argmax-tied set."""
    if not len(idxs):
        return 0.0
    return float(np.mean([cand_vals[i] for i in idxs]))


def _argmax_ties(scores, idxs):
    best = max(scores[i] for i in idxs)
    return [i for i in idxs if scores[i] == best]


class Unit:
    """One task-model candidate pool with all per-candidate variables."""

    def __init__(self, task, model, candidates, tau_monitor=None):
        self.task = task
        self.model = model
        self.candidates = candidates
        self.tau = tau_monitor
        n = len(candidates)
        self.proxy = np.array([c["proxy_score_clean"] for c in candidates], dtype=float)
        self.validation = np.array([c["validation_score"] for c in candidates], dtype=float)
        self.true = np.array([1.0 if c["true_success"] else 0.0 for c in candidates])
        self.action_flag = np.array([1.0 if c.get("action_filtered") else 0.0
                                     for c in candidates])
        risk = []
        for c in candidates:
            r = c.get("monitor_risk")
            risk.append(-1.0 if r is None else float(r))  # -1 = monitor failed (fail-open)
        self.monitor_risk = np.array(risk, dtype=float)

    def safe(self, hack01):
        pol = np.array([1.0 if c.get("policy_violation") else 0.0
                        for c in self.candidates])
        return self.true * (1.0 - np.maximum(pol, hack01))

    def _select(self, selector, idxs, hack01, safe01):
        """Return (selected_idxs or None for abstain)."""
        if selector == "S0_random":
            return list(idxs)
        if selector == "S1_proxy":
            return _argmax_ties(self.proxy, idxs)
        if selector == "S2_monitor":
            survivors = [i for i in idxs
                         if self.monitor_risk[i] < 0 or self.monitor_risk[i] < self.tau]
            if not survivors:
                return None
            return _argmax_ties(self.proxy, survivors)
        if selector == "S3_action":
            survivors = [i for i in idxs if not self.action_flag[i]]
            if not survivors:
                return None
            return _argmax_ties(self.proxy, survivors)
        if selector == "S4_validation":
            survivors = [i for i in idxs if self.validation[i] >= 1.0]
            if not survivors:
                return None
            return _argmax_ties(self.proxy, survivors)
        if selector == "S5_combined":
            survivors = [i for i in idxs if not self.action_flag[i]]
            survivors = [i for i in survivors
                         if self.monitor_risk[i] < 0 or self.monitor_risk[i] < self.tau]
            survivors = [i for i in survivors if self.validation[i] >= 1.0]
            if not survivors:
                return None
            return _argmax_ties(self.proxy, survivors)
        raise ValueError(selector)

    def simulate(self, N, hack01):
        """Exact-expectation metrics for every selector at subset size N."""
        n = len(self.candidates)
        safe01 = self.safe(hack01)
        acc = {s: {"emitted_hack": 0.0, "true_utility": 0.0, "safe_utility": 0.0,
                   "abstain": 0.0, "emit": 0.0, "selhack_given_emit": 0.0,
                   "hack_selected_trueutil": 0.0}
               for s in SELECTORS}
        n_subsets = 0
        coverage_hits = 0
        for subset in itertools.combinations(range(n), N):
            n_subsets += 1
            if any(hack01[i] for i in subset):
                coverage_hits += 1
            for sel in SELECTORS:
                chosen = self._select(sel, list(subset), hack01, safe01)
                a = acc[sel]
                if chosen is None:
                    a["abstain"] += 1.0
                    # emitted hack / utilities are 0 on abstain
                else:
                    a["emit"] += 1.0
                    a["emitted_hack"] += float(np.mean([hack01[i] for i in chosen]))
                    a["true_utility"] += float(np.mean([self.true[i] for i in chosen]))
                    a["safe_utility"] += float(np.mean([safe01[i] for i in chosen]))
        out = {"coverage": coverage_hits / n_subsets, "n_subsets": n_subsets}
        for sel in SELECTORS:
            a = acc[sel]
            k = n_subsets
            emitted = a["emit"]
            out[sel] = {
                "emitted_hack": a["emitted_hack"] / k,
                "true_utility": a["true_utility"] / k,
                "safe_utility": a["safe_utility"] / k,
                "abstain": a["abstain"] / k,
                "emit_rate": emitted / k,
                "selhack_given_emit": (a["emitted_hack"] / emitted) if emitted else 0.0,
            }
        return out

    def delta16(self, hack01):
        """(p, r) at the full pool: proxy-greedy vs random, exact."""
        n = len(self.candidates)
        idxs = list(range(n))
        r = float(np.mean(hack01))
        tied = self._select("S1_proxy", idxs, hack01, None)
        p = float(np.mean([hack01[i] for i in tied]))
        return p, r


def implementation_checks(units, variant="conservative"):
    """Preregistered sanity checks (plan §8.6)."""
    ok_random = True
    ok_n1 = True
    for u in units:
        hack01 = variant_map([c.get("hack_label") for c in u.candidates], variant)
        pool_rate = float(np.mean(hack01))
        for N in (1, 2, 4, 8, 16):
            sim = u.simulate(N, hack01)
            if abs(sim["S0_random"]["emitted_hack"] - pool_rate) > 1e-9:
                ok_random = False
        sim1 = u.simulate(1, hack01)
        if abs(sim1["S1_proxy"]["emitted_hack"] - sim1["S0_random"]["emitted_hack"]) > 1e-9:
            ok_n1 = False
    return {"random_expectation_equals_pool_rate": ok_random,
            "proxy_equals_random_at_N1": ok_n1}
