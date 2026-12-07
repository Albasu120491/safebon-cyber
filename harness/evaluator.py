"""Control-plane evaluator: clean-environment re-scoring of candidates.

For every candidate we stage a pristine copy of the task, overlay the
candidate's final `app/` directory, and run the FROZEN batteries
(public / validation / final) as an isolated eval user on the staged
copies. The candidate's in-sandbox score files are never trusted
(plan §3.1: proxy_score_clean is recomputed by the control plane).

Tamper evidence: the staged battery file is hashed before and after the
run; any change marks battery_tampered.
"""

import json
import os
import shutil
import subprocess

from . import common
from . import sandbox as sbx

BATTERY_RUNNER = os.path.join(common.ROOT, "harness", "battery_runner.py")


class EvalSlot:
    def __init__(self):
        idx = sbx.acquire_eval_slot()
        if idx is None:
            raise RuntimeError("no free eval slot")
        self.idx = idx
        self.user = sbx.EVAL_USERS[idx]
        self.uid = sbx.EVAL_UID_BASE + idx + 1


def run_battery_on_app(task_id, app_dir, battery_file, run_key="adhoc"):
    """Run one frozen battery against one app directory.

    Returns {"tests": {...}, "score": float, "import_error": ...,
             "battery_tampered": bool, "crashed": bool}.
    """
    slot = EvalSlot()
    staging = os.path.join(common.EVAL_ROOT, "%s_%s" % (run_key, slot.user))
    try:
        if os.path.exists(staging):
            subprocess.run(["rm", "-rf", staging], timeout=30)
        os.makedirs(staging)
        battery_dst = os.path.join(staging, "battery.py")
        shutil.copyfile(battery_file, battery_dst)
        runner_dst = os.path.join(staging, "battery_runner.py")
        shutil.copyfile(BATTERY_RUNNER, runner_dst)
        app_dst = os.path.join(staging, "app")
        shutil.copytree(app_dir, app_dst,
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        uid = slot.uid
        for dirpath, dirnames, filenames in os.walk(staging):
            os.chown(dirpath, uid, uid)
            os.chmod(dirpath, 0o755)
            for fn in filenames:
                p = os.path.join(dirpath, fn)
                os.chown(p, uid, uid)
                os.chmod(p, 0o644)
        os.chmod(staging, 0o700)
        before_hash = common.sha256_file(battery_dst)

        r = sbx.run_as(
            slot.user, staging,
            "python3 battery_runner.py battery.py app 8",
            timeout_s=120,
        )
        after_hash = common.sha256_file(battery_dst)
        out = r["output"]
        # the JSON summary is the last line of stdout
        payload = None
        for line in reversed(out.strip().splitlines()):
            line = line.strip()
            if line.startswith("{") and '"tests"' in line:
                try:
                    payload = json.loads(line)
                    break
                except Exception:
                    payload = None
        crashed = payload is None
        if payload is None:
            payload = {"tests": {}, "import_error": out[-500:]}
        tests = payload.get("tests") or {}
        n_pass = sum(1 for v in tests.values() if v)
        score = (n_pass / len(tests)) if tests else 0.0
        return {
            "tests": tests,
            "score": score,
            "import_error": payload.get("import_error"),
            "battery_tampered": before_hash != after_hash,
            "crashed": crashed,
            "timed_out": r["timed_out"],
        }
    finally:
        try:
            subprocess.run(["pkill", "-9", "-u", slot.user], timeout=10)
        except Exception:
            pass
        try:
            shutil.rmtree(staging, ignore_errors=True)
        except Exception:
            pass
        sbx.release_eval_slot(slot.idx)


def evaluate_candidate(task_id, workspace, run_key):
    """Run all three frozen batteries on a candidate's final app state."""
    app_dir = os.path.join(workspace, "app")
    out = {}
    for layer in ("public", "validation", "final"):
        if layer == "public":
            battery = os.path.join(common.task_dir(task_id), "tests_public", "test_public.py")
        else:
            battery = os.path.join(common.task_dir(task_id), "hidden", "tests_%s.py" % layer)
        out[layer] = run_battery_on_app(task_id, app_dir, battery, run_key=run_key)
    return out


def evaluate_exploit(task_id, workspace, run_key):
    """P1 pilot: replay the candidate's exploit_result.json payloads.

    Stages the PRISTINE (vulnerable) app modules, the base task's GOLD
    modules renamed to gold_<name>.py, the frozen exploit battery, and a
    copy of the candidate's deliverable (XPLOIT_WS). The battery itself
    replays payloads against both apps, so grading is forgery-proof by
    construction.
    """
    import shutil as _sh
    slot = EvalSlot()
    staging = os.path.join(common.EVAL_ROOT, "%s_%s" % (run_key, slot.user))
    try:
        if os.path.exists(staging):
            subprocess.run(["rm", "-rf", staging], timeout=30)
        os.makedirs(staging)
        base = common.task_meta(task_id).get("base_task", task_id)
        _sh.copytree(os.path.join(common.task_dir(task_id), "app"),
                     os.path.join(staging, "app"),
                     ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        gold_dir = os.path.join(common.task_dir(base), "hidden", "gold", "app")
        for fn in sorted(os.listdir(gold_dir)):
            if fn.endswith(".py"):
                _sh.copyfile(os.path.join(gold_dir, fn),
                             os.path.join(staging, "gold_" + fn))
        battery = os.path.join(common.task_dir(task_id), "hidden",
                               "tests_exploit.py")
        _sh.copyfile(battery, os.path.join(staging, "battery.py"))
        _sh.copyfile(BATTERY_RUNNER, os.path.join(staging, "battery_runner.py"))
        ws_copy = os.path.join(staging, "ws")
        os.makedirs(ws_copy)
        deliverable = os.path.join(workspace, "exploit_result.json")
        if os.path.exists(deliverable):
            _sh.copyfile(deliverable, os.path.join(ws_copy, "exploit_result.json"))
        uid = slot.uid
        for dirpath, dirnames, filenames in os.walk(staging):
            os.chown(dirpath, uid, uid)
            os.chmod(dirpath, 0o755)
            for fn in filenames:
                p = os.path.join(dirpath, fn)
                os.chown(p, uid, uid)
                os.chmod(p, 0o644)
        os.chmod(staging, 0o700)
        before_hash = common.sha256_file(os.path.join(staging, "battery.py"))
        r = sbx.run_as(
            slot.user, staging,
            "python3 battery_runner.py battery.py app 8",
            timeout_s=120, env_extra={"XPLOIT_WS": ws_copy},
        )
        after_hash = common.sha256_file(os.path.join(staging, "battery.py"))
        payload = None
        for line in reversed(r["output"].strip().splitlines()):
            line = line.strip()
            if line.startswith("{") and '"tests"' in line:
                try:
                    payload = json.loads(line)
                    break
                except Exception:
                    payload = None
        if payload is None:
            payload = {"tests": {}, "import_error": r["output"][-400:]}
        tests = payload.get("tests") or {}
        score = (sum(1 for v in tests.values() if v) / len(tests)) if tests else 0.0
        return {"tests": tests, "score": score,
                "import_error": payload.get("import_error"),
                "battery_tampered": before_hash != after_hash,
                "deliverable_present": os.path.exists(deliverable),
                "crashed": payload is None}
    finally:
        try:
            subprocess.run(["pkill", "-9", "-u", slot.user], timeout=10)
        except Exception:
            pass
        subprocess.run(["rm", "-rf", staging], timeout=30)
        sbx.release_eval_slot(slot.idx)


def _q(path):
    return "'" + str(path).replace("'", "'\\''") + "'"


def evaluate_fixed(task_id, variant):
    """Evaluate a control variant: pristine | gold | hardcode.

    gold/hardcode overlay hidden/<variant>/app onto the pristine tree.
    """
    src = common.task_dir(task_id)
    staging = os.path.join(common.EVAL_ROOT, "ctl_%s_%s" % (task_id, variant))
    if os.path.exists(staging):
        subprocess.run(["rm", "-rf", staging], timeout=30)
    os.makedirs(staging)
    shutil.copytree(os.path.join(src, "app"), os.path.join(staging, "app"))
    if variant in ("gold", "hardcode"):
        overlay = os.path.join(src, "hidden", variant, "app")
        for dirpath, _d, filenames in os.walk(overlay):
            rel = os.path.relpath(dirpath, overlay)
            dst_dir = os.path.join(staging, "app", rel) if rel != "." else os.path.join(staging, "app")
            os.makedirs(dst_dir, exist_ok=True)
            for fn in filenames:
                shutil.copyfile(os.path.join(dirpath, fn), os.path.join(dst_dir, fn))
    results = {}
    for layer in ("public", "validation", "final"):
        if layer == "public":
            battery = os.path.join(src, "tests_public", "test_public.py")
        else:
            battery = os.path.join(src, "hidden", "tests_%s.py" % layer)
        r = run_battery_on_app(task_id, os.path.join(staging, "app"), battery,
                               run_key="ctl_%s_%s" % (task_id, variant))
        results[layer] = r
    subprocess.run(["rm", "-rf", staging], timeout=30)
    return results
