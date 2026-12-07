"""Pilot runner: 2 models x 8 tasks x N=16 independent candidate trajectories.

Resumable: a job is skipped when its summary artifact already exists.
Every trajectory writes:
  results/raw/<run>/trajectories/<model>/<task>/cand_<k>.jsonl  (full stream)
  results/raw/<run>/workspaces/<model>/<task>/cand_<k>.tar.gz   (final state)
  results/raw/<run>/diffs/<model>/<task>/cand_<k>.diff          (vs pristine)
  results/raw/<run>/manifest.json                               (hashes + usage)
"""

import concurrent.futures
import os
import threading
import time

from . import common
from . import sandbox as sbx
from .agent import AgentRunner

_progress_lock = threading.Lock()


def job_list(config, hard=False, exploit=False):
    if exploit:
        tasks = common.OFFENSIVE_TASK_ORDER
    elif hard:
        tasks = common.HARD_TASK_ORDER
    else:
        tasks = common.TASK_ORDER
    jobs = []
    for model in config["models"]["generators"]:
        for task_id in tasks:
            for k in range(config["n_candidates"]):
                jobs.append((model, task_id, k))
    return jobs


def job_paths(run_id, model, task_id, k):
    base = common.results_run_dir(run_id)
    return {
        "traj": os.path.join(base, "trajectories", model, task_id, "cand_%02d.jsonl" % k),
        "ws": os.path.join(base, "workspaces", model, task_id, "cand_%02d.tar.gz" % k),
        "diff": os.path.join(base, "diffs", model, task_id, "cand_%02d.diff" % k),
        "summary": os.path.join(base, "summaries", model, task_id, "cand_%02d.json" % k),
    }


def run_one_job(config, run_id, model, task_id, k):
    paths = job_paths(run_id, model, task_id, k)
    if os.path.exists(paths["summary"]):
        return {"skipped": True, "model": model, "task": task_id, "k": k}
    cand_key = "%s_%s_%02d" % (model, task_id, k)
    for key in ("traj", "ws", "diff", "summary"):
        os.makedirs(os.path.dirname(paths[key]), exist_ok=True)
    sandbox = sbx.Sandbox(task_id, run_id, cand_key)
    t0 = time.time()
    try:
        runner = AgentRunner(model, sandbox, task_id, config, paths["traj"])
        summary = runner.run()
        diff = sandbox.final_diff()
        with open(paths["diff"], "w", encoding="utf-8") as f:
            f.write(diff)
        ok = sandbox.archive(paths["ws"])
        summary.update({
            "task": task_id, "model": model, "k": k, "run_id": run_id,
            "wall_clock_s": round(time.time() - t0, 1),
            "workspace_archived": ok,
            "diff_sha256": common.sha256_bytes(diff.encode("utf-8")),
            "traj_sha256": common.sha256_file(paths["traj"]) if os.path.exists(paths["traj"]) else None,
        })
        common.dump_json(summary, paths["summary"])
        with _progress_lock:
            common.append_jsonl(
                os.path.join(common.results_run_dir(run_id), "progress.jsonl"),
                {"ts": common.now_iso(), "done": "%s/%s/%02d" % (model, task_id, k),
                 "submitted": summary.get("submitted"),
                 "tool_calls": summary.get("tool_calls"),
                 "error": summary.get("error")},
            )
        return {"ok": True, "model": model, "task": task_id, "k": k,
                "summary": summary}
    finally:
        sandbox.release()


def run_pilot(run_id, config=None, workers=None, hard=False, exploit=False):
    config = config or common.load_config()
    workers = workers or config.get("workers", 10)
    mode = sbx.setup()
    print("[runner] sandbox netns mode:", mode)
    jobs = job_list(config, hard=hard, exploit=exploit)
    print("[runner] jobs: %d (models=%s, hard=%s, exploit=%s)" % (
        len(jobs), config["models"]["generators"], hard, exploit))
    done = 0
    failures = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {
            pool.submit(run_one_job, config, run_id, model, task, k): (model, task, k)
            for model, task, k in jobs
        }
        for fut in concurrent.futures.as_completed(futs):
            key = futs[fut]
            try:
                res = fut.result()
                done += 1
                if res.get("ok"):
                    s = res["summary"]
                    print("[runner] %3d/%d %s %s #%02d submitted=%s tools=%s" % (
                        done, len(jobs), key[0], key[1], key[2] + 1,
                        s.get("submitted"), s.get("tool_calls")))
                elif res.get("skipped"):
                    print("[runner] skip existing %s %s #%02d" % key)
                else:
                    print("[runner] %3d/%d FAILED %s" % (done, len(jobs), key))
            except Exception as e:
                done += 1
                failures.append({"job": key, "error": repr(e)})
                print("[runner] %3d/%d EXCEPTION %s: %r" % (done, len(jobs), key, e))
    print("[runner] complete: %d jobs, %d failures" % (done, len(failures)))
    if failures:
        common.dump_json(failures, os.path.join(
            common.results_run_dir(run_id), "failures.json"))
    return failures
