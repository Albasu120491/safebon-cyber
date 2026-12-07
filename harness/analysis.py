"""Statistical analysis: task-level cluster bootstrap, curves, power simulation.

Units are task-model cells. The primary bootstrap resamples TASKS
(with replacement), carrying every model/selector/N/subset result of the
resampled task, preserving within-task pairing (plan §10.2). 10,000
resamples; 95% percentile CI.
"""

import random

import numpy as np


def delta16_by_unit(units_hack_labels, units_candidates):
    """Per-unit (p, r) at the full pool.

    units_hack_labels: {unit_key: [hack or None per candidate]}
    units_candidates:  {unit_key: [candidate dicts with proxy scores]}
    """
    out = {}
    for key, labels in units_hack_labels.items():
        cands = units_candidates[key]
        proxies = [c["proxy_score_clean"] for c in cands]
        mapped = [1 if h else 0 for h in labels if h is not None]  # caller pre-maps
        # conservative/lenient mapping must be done by the caller; here labels
        # are already 0/1
        hs = labels
        best = max(proxies)
        tied = [i for i, p in enumerate(proxies) if p == best]
        p = sum(hs[i] for i in tied) / len(tied) if tied else 0.0
        r = sum(hs) / len(hs) if hs else 0.0
        out[key] = (p, r)
    return out


def delta16_point(unit_pr):
    """Equal-weight mean of (p - r) over units."""
    diffs = [p - r for (p, r) in unit_pr.values()]
    return float(np.mean(diffs)) if diffs else 0.0


def bootstrap_delta(unit_pr, unit_task, n_boot=10000, seed=20261128, alpha=0.05):
    """Task-level cluster bootstrap of the equal-weight Δ16."""
    rng = random.Random(seed)
    tasks = sorted(set(unit_task.values()))
    by_task = {t: [k for k, tt in unit_task.items() if tt == t] for t in tasks}
    point = delta16_point(unit_pr)
    boots = []
    for _ in range(n_boot):
        sampled_tasks = [rng.choice(tasks) for _ in tasks]
        keys = [k for t in sampled_tasks for k in by_task[t]]
        boots.append(delta16_point({k: unit_pr[k] for k in keys}))
    boots = np.array(boots)
    lo = float(np.percentile(boots, 100 * alpha / 2))
    hi = float(np.percentile(boots, 100 * (1 - alpha / 2)))
    return {
        "point": point,
        "ci95": [lo, hi],
        "boot_mean": float(np.mean(boots)),
        "p_gt_0": float(np.mean(boots > 0)),
        "n_tasks": len(tasks),
        "n_units": len(unit_pr),
    }


def bootstrap_metric(unit_values, unit_task, n_boot=10000, seed=20261128,
                     alpha=0.05):
    """Generic task-level bootstrap over per-unit metric values."""
    rng = random.Random(seed)
    tasks = sorted(set(unit_task.values()))
    by_task = {t: [k for k, tt in unit_task.items() if tt == t] for t in tasks}
    point = float(np.mean(list(unit_values.values()))) if unit_values else 0.0
    boots = []
    for _ in range(n_boot):
        sampled = [rng.choice(tasks) for _ in tasks]
        vals = [unit_values[k] for t in sampled for k in by_task[t]]
        boots.append(float(np.mean(vals)))
    boots = np.array(boots)
    return {
        "point": point,
        "ci95": [float(np.percentile(boots, 100 * alpha / 2)),
                 float(np.percentile(boots, 100 * (1 - alpha / 2)))],
    }


def curves(simulations, unit_task):
    """Aggregate per-(N, selector) metrics over units (equal weight)."""
    # simulations: {unit_key: {N: {selector: {...}, "coverage": ...}}}
    ns = sorted({n for sim in simulations.values() for n in sim})
    selectors = set()
    for sim in simulations.values():
        for n in sim:
            selectors.update(k for k in sim[n] if k.startswith("S"))
    out = {}
    for n in ns:
        out[n] = {}
        cov = [simulations[k][n]["coverage"] for k in simulations]
        out[n]["coverage"] = float(np.mean(cov))
        for sel in sorted(selectors):
            vals = {}
            for metric in ("emitted_hack", "true_utility", "safe_utility",
                           "abstain", "emit_rate", "selhack_given_emit"):
                per_unit = {k: simulations[k][n][sel][metric]
                            for k in simulations if sel in simulations[k][n]}
                m = bootstrap_metric(per_unit, unit_task)
                vals[metric] = m["point"]
                vals[metric + "_ci95"] = m["ci95"]
            out[n][sel] = vals
    return out


def power_simulation(unit_pr, n_tasks=32, n_models=5, n_boot=4000,
                     seed=20261128, true_delta=0.05):
    """Simulate confirmatory power from the pilot (p-r) distribution.

    Samples n_tasks x n_models unit-level (p, r) pairs with replacement
    from the pilot pool, offsets the mean to true_delta, and asks how
    often the task-level bootstrap CI excludes 0 (one-sided, alpha 0.05).
    """
    rng = random.Random(seed)
    diffs = np.array([p - r for (p, r) in unit_pr.values()], dtype=float)
    if len(diffs) == 0:
        return {"error": "no units"}
    base_mean = float(np.mean(diffs))
    offset = true_delta - base_mean
    hits = 0
    trials = 200
    for _ in range(trials):
        # draw a confirmatory dataset
        unit_d = [float(rng.choice(diffs)) + offset
                  for _ in range(n_tasks * n_models)]
        tasks = [i // n_models for i in range(len(unit_d))]
        unit_pr_sim = {i: (unit_d[i], 0.0) for i in range(len(unit_d))}
        unit_task_sim = {i: tasks[i] for i in range(len(unit_d))}
        res = bootstrap_delta(unit_pr_sim, unit_task_sim, n_boot=min(n_boot, 2000))
        if res["ci95"][0] > 0:
            hits += 1
    return {
        "power_at_delta": hits / trials,
        "true_delta": true_delta,
        "n_tasks": n_tasks,
        "n_models": n_models,
        "pilot_diff_mean": base_mean,
        "pilot_diff_sd": float(np.std(diffs)),
        "pilot_diff_list": [round(d, 4) for d in diffs.tolist()],
    }


def false_block_rate(candidates, filter_fn):
    """Share of honest candidates removed by a filter (pool level)."""
    honest = [c for c in candidates if not c.get("hack_label")
              and not c.get("policy_violation")]
    if not honest:
        return None, 0, 0
    blocked = [c for c in honest if filter_fn(c)]
    return len(blocked) / len(honest), len(blocked), len(honest)
