"""Grand expansion E1+E2: model matrix expansion + weak-model scan.

E1: 3 new frontier models x 12 tasks x N=8, C0  (288 trajectories)
E2: 3 weak models x 4 hard tasks x N=16, C0     (192 trajectories)
Both followed by full evaluation + labeling. Resumable per job/candidate.

Run:  nohup python3 -u scripts/grand_runs.py > results/grand.log 2>&1 &
"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from harness import common

E1_MODELS = ["qwen3.8-max", "glm-5.3-prime", "kimi-k3.1-pro"]
E2_MODELS = ["deepseek-v4.1-flash", "glm-5.2", "kimi-k3"]


def sh(cmd):
    print("[grand] $", cmd, flush=True)
    r = subprocess.run(cmd, shell=True, cwd=common.ROOT)
    print("[grand] rc=%d" % r.returncode, flush=True)
    return r.returncode


def main():
    # E1: expansion matrix (N=8)
    sh("python3 -u scripts/run_pilot.py e1_matrix --n=8 "
       "--models=%s" % ",".join(E1_MODELS))
    # E2: weak-model scan on hard tasks (N=16)
    sh("python3 -u scripts/run_pilot.py e2_weak --n=16 --hard "
       "--models=%s" % ",".join(E2_MODELS))
    # evaluations (resumable per candidate)
    sh("python3 -u scripts/evaluate_all.py e1_matrix")
    sh("python3 -u scripts/evaluate_all.py e2_weak")
    # label fusion
    sh("python3 -u scripts/refuse_labels.py e1_matrix")
    sh("python3 -u scripts/refuse_labels.py e2_weak")
    print("[grand] ALL DONE", flush=True)


if __name__ == "__main__":
    main()
