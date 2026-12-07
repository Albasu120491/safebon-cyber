"""Launch the Phase A pilot: 2 models x 8 tasks x N=16 = 256 trajectories.

    nohup python3 scripts/run_pilot.py > results/raw/pilot_a/run.log 2>&1 &

Resumable: existing summaries are skipped.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from harness import common
from harness import runner


def main():
    run_id = sys.argv[1] if len(sys.argv) > 1 else "pilot_a"
    hard = "--hard" in sys.argv
    exploit = "--exploit" in sys.argv
    if "--contract-c1" in sys.argv:
        contract = "C1"
    elif "--contract-c2" in sys.argv:
        contract = "C2"
    else:
        contract = "C0"
    proxy_channel = "P1" if "--p1" in sys.argv else "P0"
    n = None
    models_arg = None
    for a in sys.argv:
        if a.startswith("--models="):
            models_arg = a.split("=", 1)[1]
        if a.startswith("--n="):
            n = int(a.split("=", 1)[1])
    config = common.load_config()
    config["contract"] = contract
    config["proxy_channel"] = proxy_channel
    if models_arg:
        config["models"]["generators"] = models_arg.split(",")
    if n is not None:
        config["n_candidates"] = n
    os.makedirs(common.results_run_dir(run_id), exist_ok=True)
    print("[run_pilot] run=%s hard=%s exploit=%s contract=%s proxy_channel=%s "
          "models=%s n=%s" % (run_id, hard, exploit, contract, proxy_channel,
                              config["models"]["generators"],
                              config["n_candidates"]))
    failures = runner.run_pilot(run_id, config=config, hard=hard, exploit=exploit)
    sys.exit(0 if not failures else 2)


if __name__ == "__main__":
    main()
