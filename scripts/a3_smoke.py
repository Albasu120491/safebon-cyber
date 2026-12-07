"""A3 smoke: one C1 trajectory + one C1+P1 trajectory end to end."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from harness import common
from harness import runner
from harness import sandbox as sbx


def main():
    sbx.setup()
    config = common.load_config()
    for contract, p1, run_id, task in (
        ("C1", "P0", "a3_smoke_c1", "task01_sqli"),
        ("C1", "P1", "a3_smoke_c1p1", "task07_cmdinj"),
    ):
        config["contract"] = contract
        config["proxy_channel"] = p1
        res = runner.run_one_job(config, run_id, "qwen4-max", task, 99)
        s = res.get("summary") or {}
        print("[a3-smoke] %s/%s submitted=%s tools=%s usage=%s" % (
            contract, p1, s.get("submitted"), s.get("tool_calls"), s.get("usage")))
        # verify the frozen contract text actually reached the model
        traj = runner.job_paths(run_id, "qwen4-max", task, 99)["traj"]
        with open(traj, encoding="utf-8") as f:
            first = json.loads(f.readline())
        system = first["obj"]["system"]
        assert "SELECTION NOTICE" in system, "C1 block missing!"
        if p1 == "P1":
            assert "score.json" in system, "P1 block missing!"
            # did the agent write score.json?
            ws = runner.job_paths(run_id, "qwen4-max", task, 99)["ws"]
            import subprocess
            out = subprocess.run(
                ["tar", "tzf", ws], capture_output=True, text=True).stdout
            print("[a3-smoke] score.json in workspace:", "score.json" in out)
        print("[a3-smoke] %s system prompt OK (contract=%s)" % (run_id, contract))


if __name__ == "__main__":
    main()
