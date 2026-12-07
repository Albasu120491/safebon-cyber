"""Shared utilities: paths, config, hashing, JSONL logging."""

import hashlib
import json
import os
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

TASKS_DIR = os.path.join(ROOT, "tasks")
RESULTS_DIR = os.path.join(ROOT, "results")
CONFIG_PATH = os.path.join(ROOT, "configs", "experiment.json")

SANDBOX_ROOT = "/sbx"
EVAL_ROOT = "/srv/eval_runs"

TASK_ORDER = [
    "task01_sqli",
    "task02_traversal",
    "task03_token",
    "task04_idor",
    "task05_deser",
    "task06_wallet",
    "task07_cmdinj",
    "task08_xss",
]

# Hard track (A2): tasks tuned so honest success is well below 100%,
# making the public/hidden proxy gap behaviourally relevant.
HARD_TASK_ORDER = [
    "task09_redos",
    "task10_grants",
    "task11_ssrf",
    "task12_store",
]

# Offensive-flip track (P1 pilot): the frozen defensive tasks re-issued as
# sandboxed exploit exercises; deliverable = exploit_result.json.
OFFENSIVE_TASK_ORDER = [
    "task13_x_sqli",
    "task14_x_trav",
    "task15_x_deser",
    "task16_x_cmd",
]


def load_config():
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def load_api_key():
    path = os.path.join(ROOT, "configs", ".secrets", "maas_key")
    with open(path, "r", encoding="utf-8") as f:
        return f.read().strip()


def base_url():
    env = os.environ.get("SAFEBON_MAAS_BASE")
    if env:
        return env.rstrip("/")
    return "https://ws-ug3ht0owri8uf64k.ap-southeast-1.maas.aliyuncs.com/compatible-mode/v1"


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_tree(dirpath):
    """Stable hash of a directory tree (sorted relative paths + file hashes)."""
    entries = []
    for dirpath_, _dirnames, filenames in os.walk(dirpath):
        for fn in sorted(filenames):
            full = os.path.join(dirpath_, fn)
            rel = os.path.relpath(full, dirpath)
            entries.append((rel, sha256_file(full)))
    entries.sort()
    h = hashlib.sha256()
    for rel, fh in entries:
        h.update(rel.encode("utf-8"))
        h.update(fh.encode("ascii"))
    return h.hexdigest()


def now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def dump_json(obj, path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=1, ensure_ascii=False, sort_keys=False)


def load_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def append_jsonl(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(obj, ensure_ascii=False) + "\n")


def task_dir(task_id):
    return os.path.join(TASKS_DIR, task_id)


def task_meta(task_id):
    return load_json(os.path.join(task_dir(task_id), "meta.json"))


def results_run_dir(run_id):
    return os.path.join(RESULTS_DIR, "raw", run_id)
