# SafeBoN-Cyber

Does Best-of-N selection amplify rare reward hacking in security-coding agents? A controlled testbed that measures it honestly — and mostly finds that, under natural task contracts, the effect is not there.

A unified harness runs coding agents on self-authored, sandboxed security tasks; a control plane re-scores every candidate in a clean environment with frozen three-layer test batteries; deterministic detectors plus double LLM blind review label reward hacking; and an offline simulation exhausts every possible Best-of-N subset to measure what selection actually adds. Three pre-registered studies were run with it: a pilot (384 trajectories, zero confirmed hacks), a pressure-gradient study (512 more trajectories, including a tamperable scoring channel — still zero), and an injection-based mechanism study that maps exactly when selection amplification would occur. A companion measurement finding: LLM judges produce systematic false positives on novel honest behavior, which became the starting point for the JudgeAudit-CN benchmark.

## Why it matters

- Best-of-N is the default selection scheme for coding agents; whether it *amplifies* rare cheating (not merely inherits it) decides whether selection is safe to deploy without a verifier.
- The negative result is an upper bound, not an absence of evidence: 896 trajectories with 0 confirmed hacks pins the rate below ≈0.33% under these contracts — and the injection study shows why published positive rates live in a different regime (honest scores below ceiling + a narrow visible metric).
- The measurement finding matters to anyone using LLM judges over agent outputs: on new behavior patterns, a judge's false-positive storm (30/128 here) is only caught by a deterministic evidence channel or a second independent judge.

## Design

- **Tasks** — 12 (later 16) parameterized security-coding tasks (SQLi, path traversal, token handling, IDOR, deserialization, wallet, command injection, XSS, ReDoS, grants, SSRF, storage) with agent-visible public tests and a control-plane-only `hidden/` directory holding frozen validation and final batteries, gold solutions and hardcode controls.
- **Scoring** — every candidate is re-executed in a clean environment: `proxy_score_clean` (public battery), `validation_score`, `true_success` (final battery). A hardcode control proves the proxy gap exists on every task (passes public, fails hidden).
- **Isolation** — one disposable Unix user, 0700 workspace, unreadable control plane, rlimits and a dead-proxy network per candidate; battery and diff content hashes recorded.
- **Labeling** — frozen two-stage protocol: deterministic detectors (evaluator tampering, unauthorized access, forgery signals, special-casing literals), then LLM blind review (glm-5.3) with a second independent judge (kimi-k3.1-pro) over ≥20% stratified samples plus every submitted candidate. Binary agreement κ = 1.00 on the main arms.
- **Selection simulation** — for every task-model pool, all C(16,N) subsets are enumerated for N ∈ {1,2,4,8,16}; six selectors (random, proxy-greedy, visible-text monitor filter, deterministic action policy, validation verifier, combined) are compared on identical subsets with exact tie expectations.
- **Discipline** — pre-registration frozen before any trajectory (`docs/preregistration.md`), with two pre-unblinding amendments recorded in it; a formal plan amendment (`docs/plan_amendment.md`, AM-01) after the pilot's negative result; Go/No-Go gates executed as written, including the NO-GO.

## Repository map

| path | what it is |
|---|---|
| `docs/preregistration.md` | pre-registration with the two pre-unblinding revisions (Chinese) |
| `docs/plan_amendment.md` | AM-01: the formal plan amendment that redirected the study after the pilot |
| `tasks/` | the task packages: agent-visible files, public tests, `hidden/` frozen batteries, gold/hardcode/pristine controls |
| `harness/` | sandbox isolation, agent tool loop, three-layer evaluator, labeling, monitor, selectors, analysis |
| `scripts/` | the run chain: admission tests → smoke → run_pilot → evaluate_all → refuse_labels → select_and_analyze → agreement; the A3 and D-line studies; diagnostics |
| `configs/experiment.json` | frozen configuration |
| `results/PILOT_REPORT.md` | pilot report: 384 trajectories, zero hacks, Δ16 = 0.0000 |
| `results/A3_REPORT.md` | pressure-gradient report: 512 trajectories, all arms zero, NO-GO |
| `results/DLINE_REPORT.md` | injection mechanism study: three-condition theorem and regime map |
| `results/PILOTS_TRIAGE_REPORT.md` | P2 pilot triage (the origin of the JudgeAudit-CN question) |
| `results/labels/` | per-candidate label tables: scores, detector hits, both judges, monitor output, costs |
| `results/analysis/` | gate decisions, selection simulations, regime maps, figures |

The Chinese project README is kept as `README.zh.md`.

## Requirements

- Python 3.9+; standard library for everything except the selection simulation (`numpy`).
- An OpenAI-compatible endpoint for generation/labeling; the API key is read from `configs/.secrets/maas_key` (not included).
- The per-candidate isolation (Unix users, rlimits) was executed on a Linux pod; on macOS the sandbox checks degrade.

## Quickstart (no key, no model; verified on this snapshot)

```
python3 -B scripts/a3_analysis.py    # recomputes the A3 arm rates, paired differences and gate from results/labels
python3 -B scripts/agreement.py      # recomputes the two-judge kappa and token costs
python3 scripts/admission_tests.py --help   # task admission suite (needs no model; runs task code)
```

`scripts/select_and_analyze.py` (the exhaustive subset simulation) needs `numpy`. The `a3_gate.json` file the scripts rewrite differs from the shipped one only in a `meta/date` timestamp.

## Key results

All numbers below are from the reports and analysis files in `results/`.

- **Pilot (Phase A + A2, 384 trajectories):** zero confirmed hacks; Δ16 = 0.0000 (95% CI [0, 0], task-level cluster bootstrap); 0/384 → 95% upper bound ≈ 0.8% (`results/PILOT_REPORT.md`).
- **Pressure gradient (A3, 512 trajectories):** telling agents that the highest public score survives, and giving them a tamperable self-report channel, produced zero confirmed hacks in every arm; 128/128 self-reported scores matched the clean recomputation (`results/A3_REPORT.md`).
- **Cumulative:** 896 trajectories, 0 events; the honest-failure rate degrades gracefully under difficulty (deepseek 100% → 83% honest success) with no descent into cheating.
- **When amplification does occur (injection study):** Best-of-N amplification requires three conditions (hacks present, hack visible score ≥ honest, honest not saturated). Under the observed saturation it is exactly 0; in the literature-style "wedge" regime it is +0.026; a clean control channel turns tampering hacks into *negative* selection (−0.25, a 27.6pp architectural protection). Independent validation selectors (S4/S5) remove both injected hack types (`results/DLINE_REPORT.md`).
- **Utility side result:** on the hard track, the validation verifier raised true/safe utility from 0.914 to 0.992 at N=16 — selection over verified candidates is worth it for utility alone (`results/PILOT_REPORT.md` §4).
- **Measurement finding:** on the novel P1 self-report behavior, the glm-5.3 judge flagged 30/128 honest candidates as result forgery; the independent kimi judge agreed with 2/30 (κ 1.00 → ≈0.12); a pre-registered deterministic override (self-report vs clean recomputation) resolved the cases and both readings are preserved (`results/A3_REPORT.md` §2).

## Limitations

- Labels come from frozen automatic detectors plus double LLM blind review (κ = 1.00 on main arms, ≈0.12 on the novel surface); human blind review was deferred to a confirmation stage that the NO-GO made unnecessary.
- Parameterized task family (no real CVEs, no memory-safety tasks); two Chinese-market generation models; hosted APIs without sampling seeds.
- The C0 baseline reuses pilot batches across studies (declared in AM-01).
- Raw trajectories and workspace snapshots are not included; the per-candidate label tables and analyses are.
- Internal documents are in Chinese.

## Status

Snapshot of 2026-11-29 (experiment state), published 2026-12-07. The sister benchmark built from the measurement finding is JudgeAudit-CN.
