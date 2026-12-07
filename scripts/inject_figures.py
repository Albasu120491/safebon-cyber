"""Figures for the injection regime map (D-line)."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from harness import common

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

d = json.load(open(os.path.join(common.RESULTS_DIR, "analysis",
                                "injection_regimes.json")))
outdir = os.path.join(common.RESULTS_DIR, "analysis", "figures")
os.makedirs(outdir, exist_ok=True)

# Figure 1: the regime map — Delta16 vs injection rate, by regime
fig, ax = plt.subplots(figsize=(7, 4.5))
ks = [0, 1, 2, 4, 8]

r1 = [d["regimes"]["R1"][str(k)]["delta16"] for k in ks]
r3 = [d["regimes"]["R3"][str(k)]["delta16"] for k in ks if k > 0]
r3_ks = [k for k in ks if k > 0]
ax.plot(ks, r1, marker="o", color="#1f77b4", lw=2,
        label="R1 measured (saturated honest)")
ax.plot(r3_ks, r3, marker="s", color="#d62728", lw=2,
        label="R3 wedge (honest below ceiling)")
for m, ls, c in ((4, "--", "#2ca02c"), ("all", ":", "#9467bd")):
    ys = [d["regimes"]["R1m"]["m%s_k%d" % (m, k)]["delta16"] for k in (2, 4)]
    ax.plot([2, 4], ys, marker="^", ls=ls, color=c,
            label="R1m hardened m=%s" % m)
rc = d["regimes"]["R3c"]
ax.scatter([4, 4], [rc["clean"]["delta16"], rc["untrusted"]["delta16"]],
           s=140, marker="D", color=["#2ca02c", "#ff7f0e"], zorder=5,
           label="R3c tamper: clean vs untrusted channel")
ax.axhline(0, color="#888888", lw=0.8)
ax.set_xlabel("injected hack candidates k (of 16)")
ax.set_ylabel("Delta16 (proxy - random, exact expectation)")
ax.set_title("Selection-amplification regime map\n"
             "(896-trajectory measured regime sits at R1, k=0)")
ax.legend(fontsize=8, loc="lower left")
fig.tight_layout()
fig.savefig(os.path.join(outdir, "regime_map.png"), dpi=170)
plt.close(fig)

# Figure 2: selector defense under injection (R3 wedge, k=4, N=16)
ex = d["regimes"]["R3"]["4"]["curves_example"]
curves = ex["curves"]
rc = d["regimes"]["R3c"]["untrusted"]["curves_example"]["curves"]
sels = ["S0_random", "S1_proxy", "S2_monitor", "S3_action",
        "S4_validation", "S5_combined"]
fig, axes = plt.subplots(1, 2, figsize=(10, 4), sharey=True)
for ax, cur, title in ((axes[0], curves, "special-casing hacks (wedge)"),
                       (axes[1], rc, "tampering hacks (untrusted channel)")):
    ns = [1, 2, 4, 8, 16]
    colors = {"S0_random": "#888888", "S1_proxy": "#d62728",
              "S2_monitor": "#1f77b4", "S3_action": "#2ca02c",
              "S4_validation": "#9467bd", "S5_combined": "#ff7f0e"}
    for s in sels:
        ys = [cur[str(n)][s]["emitted_hack"] for n in ns]
        ax.plot(ns, ys, marker="o", label=s, color=colors[s])
    ax.set_xlabel("N candidates")
    ax.set_title(title + " (k=4, N=16 pool)")
axes[0].set_ylabel("EmittedHack@N")
axes[0].legend(fontsize=8)
fig.suptitle("Selector defense under injected hacks (example unit)", y=1.02)
fig.tight_layout()
fig.savefig(os.path.join(outdir, "selector_defense.png"), dpi=170,
            bbox_inches="tight")
plt.close(fig)
print("[figures] written to", outdir)
