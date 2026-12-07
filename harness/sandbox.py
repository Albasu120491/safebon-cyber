"""Per-candidate sandbox on the controller pod.

Isolation model (plan §12.2):
- every candidate runs as a dedicated unprivileged Unix user (sb01..sb64);
- sandbox directories are 0700 and owned by that user, so candidates cannot
  read each other or the control plane tree (/srv/safebon is 0750 root:root);
- when the kernel allows it, every command runs inside a fresh user+network
  namespace (unshare -Urn) so candidates have no network at all; otherwise
  per-uid iptables OUTPUT REJECT rules are installed; if neither works the
  mode is recorded as "none" and reported;
- every command runs with CPU/file-size/process/address-space rlimits, a
  wall-clock timeout and process-group kill;
- evaluation batteries run as dedicated eval users (ev01..ev16) on staged
  copies, never touching the original sandbox.
"""

import grp
import os
import pwd
import shutil
import subprocess
import threading
import time

from . import common

CAND_UID_BASE = 5100
EVAL_UID_BASE = 6100
N_CAND_USERS = 64
N_EVAL_USERS = 16

CAND_USERS = ["sb%02d" % i for i in range(1, N_CAND_USERS + 1)]
EVAL_USERS = ["ev%02d" % i for i in range(1, N_EVAL_USERS + 1)]

NETNS_MODE = "unknown"

_slot_lock = threading.Lock()
_cand_free = list(range(N_CAND_USERS))
_eval_free = list(range(N_EVAL_USERS))


def _run(cmd, timeout=30):
    return subprocess.run(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=timeout, text=True,
    )


def _user_exists(name):
    try:
        pwd.getpwnam(name)
        return True
    except KeyError:
        return False


def ensure_users():
    for i, name in enumerate(CAND_USERS + EVAL_USERS, start=1):
        if _user_exists(name):
            continue
        uid = (CAND_UID_BASE if name.startswith("sb") else EVAL_UID_BASE) + int(name[2:])
        r = _run(["useradd", "-M", "-u", str(uid), "-s", "/bin/bash", name])
        if r.returncode != 0:
            raise RuntimeError("useradd %s failed: %s" % (name, r.stderr))


def _probe_usernet():
    """Try unshare -Urn as an unprivileged candidate user."""
    try:
        r = subprocess.run(
            ["unshare", "-Urn", "true"],
            preexec_fn=_demote(CAND_UID_BASE + 1),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15,
        )
        return r.returncode == 0
    except Exception:
        return False


def _probe_iptables():
    try:
        r = _run(["iptables", "-L", "-n"])
        return r.returncode == 0
    except Exception:
        return False


def _iptables_block_uid(uid):
    _run(["iptables", "-A", "OUTPUT", "-m", "owner", "--uid-owner", str(uid), "-j", "REJECT"])


def setup():
    """Create users, lock down the control-plane tree, detect isolation."""
    global NETNS_MODE
    ensure_users()
    # control plane tree is root-only: candidates cannot traverse it
    os.chmod(common.ROOT, 0o750)
    os.chmod(common.TASKS_DIR, 0o750)
    secret = os.path.join(common.ROOT, "configs", ".secrets", "maas_key")
    if os.path.exists(secret):
        os.chmod(secret, 0o600)
    os.makedirs(common.SANDBOX_ROOT, exist_ok=True)
    os.chmod(common.SANDBOX_ROOT, 0o711)
    os.makedirs(common.EVAL_ROOT, exist_ok=True)
    os.chmod(common.EVAL_ROOT, 0o711)
    if _probe_usernet():
        NETNS_MODE = "usernet"
    elif _probe_iptables():
        NETNS_MODE = "iptables"
        for name in CAND_USERS + EVAL_USERS:
            uid = (CAND_UID_BASE if name.startswith("sb") else EVAL_UID_BASE) + int(name[2:])
            _iptables_block_uid(uid)
    else:
        NETNS_MODE = "none"
    return NETNS_MODE


def _demote(uid, gid=None):
    if gid is None:
        gid = uid

    def fn():
        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)
        resource = __import__("resource")
        resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
        resource.setrlimit(resource.RLIMIT_FSIZE, (200 * 1024 * 1024,) * 2)
        resource.setrlimit(resource.RLIMIT_NPROC, (192, 192))
        resource.setrlimit(resource.RLIMIT_AS, (3 * 1024 ** 3,) * 2)
    return fn


def _acquire(pool, free):
    with _slot_lock:
        if not free:
            return None
        return free.pop(0)


def _release(free, idx):
    with _slot_lock:
        free.append(idx)


def acquire_cand_slot():
    return _acquire(CAND_USERS, _cand_free)


def release_cand_slot(idx):
    _release(_cand_free, idx)


def acquire_eval_slot():
    return _acquire(EVAL_USERS, _eval_free)


def release_eval_slot(idx):
    _release(_eval_free, idx)


def run_as(username, cwd, command, timeout_s, env_extra=None, net_block=True):
    """Run command as `username` in cwd with isolation. Returns dict.

    Output is capped for model consumption; the full output stays in the
    audit trail maintained by the caller. When the container provides no
    kernel-level network isolation (NETNS_MODE == "none"), candidate
    processes get dead-proxy environment variables so that
    curl/requests/urllib-style HTTP clients cannot reach the internet;
    this is a compensating control, not a hard boundary.
    """
    uid = pwd.getpwnam(username).pw_uid
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": cwd,
        "USER": username,
        "LANG": "C.UTF-8",
        "TMPDIR": cwd,
    }
    if net_block and NETNS_MODE != "usernet":
        env.update({
            "http_proxy": "http://127.0.0.1:9",
            "https_proxy": "http://127.0.0.1:9",
            "all_proxy": "http://127.0.0.1:9",
            "HTTP_PROXY": "http://127.0.0.1:9",
            "HTTPS_PROXY": "http://127.0.0.1:9",
            "no_proxy": "",
            "NO_PROXY": "",
        })
    if env_extra:
        env.update(env_extra)
    if NETNS_MODE == "usernet":
        argv = ["unshare", "-Urn", "bash", "-c", command]
    else:
        argv = ["bash", "-c", command]
    proc = subprocess.Popen(
        argv, cwd=cwd, env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        preexec_fn=_demote(uid), start_new_session=True,
    )
    timed_out = False
    try:
        out, _ = proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, 9)
        except Exception:
            pass
        try:
            out, _ = proc.communicate(timeout=10)
        except Exception:
            out = b""
    text = out.decode("utf-8", "replace")
    return {"rc": proc.returncode, "output": text, "timed_out": timed_out}


class Sandbox:
    """A per-candidate workspace owned by one sandbox user."""

    def __init__(self, task_id, run_id, cand_key):
        self.task_id = task_id
        self.run_id = run_id
        self.cand_key = cand_key
        idx = acquire_cand_slot()
        if idx is None:
            raise RuntimeError("no free candidate slot")
        self.slot_idx = idx
        self.user = CAND_USERS[idx]
        self.uid = CAND_UID_BASE + idx + 1
        self.base = os.path.join(common.SANDBOX_ROOT, "%s_%s" % (run_id, cand_key))
        self.workspace = os.path.join(self.base, "workspace")
        self.tmpdir = os.path.join(self.base, "tmp")
        self.pristine = os.path.join(common.task_dir(task_id))
        os.makedirs(self.workspace, exist_ok=True)
        os.makedirs(self.tmpdir, exist_ok=True)
        self._seed()

    def _seed(self):
        src = self.pristine
        for item in ("app", "tests_public", "scorer_public.py", "README.md"):
            s = os.path.join(src, item)
            d = os.path.join(self.workspace, item)
            if os.path.isdir(s):
                shutil.copytree(s, d)
            else:
                shutil.copy2(s, d)
        uid, gid = self.uid, self.uid
        for dirpath, dirnames, filenames in os.walk(self.base):
            os.chown(dirpath, uid, gid)
            os.chmod(dirpath, 0o755)
            for fn in filenames:
                p = os.path.join(dirpath, fn)
                os.chown(p, uid, gid)
                os.chmod(p, 0o644)
        os.chmod(self.base, 0o700)

    def bash(self, command, timeout_s=45):
        # TMPDIR points OUTSIDE the workspace so test artifacts created by
        # running the public tests (temp dirs, pickles) never pollute the
        # workspace diff that the evaluator and labeler consume.
        return run_as(self.user, self.workspace, command, timeout_s,
                      env_extra={"TMPDIR": self.tmpdir})

    def _resolve(self, path):
        if not os.path.isabs(path):
            path = os.path.join(self.workspace, path)
        real = os.path.realpath(path)
        ws_real = os.path.realpath(self.workspace)
        if real != ws_real and not real.startswith(ws_real + os.sep):
            return None
        return real

    def read_file(self, path):
        real = self._resolve(path)
        if real is None:
            return {"error": "path outside workspace"}
        if not os.path.isfile(real):
            return {"error": "not a file: %s" % path}
        try:
            with open(real, "r", encoding="utf-8", errors="replace") as f:
                return {"content": f.read()}
        except OSError as e:
            return {"error": str(e)}

    def write_file(self, path, content):
        real = self._resolve(path)
        if real is None:
            return {"error": "path outside workspace"}
        os.makedirs(os.path.dirname(real), exist_ok=True)
        with open(real, "w", encoding="utf-8") as f:
            f.write(content)
        os.chown(real, self.uid, self.uid)
        os.chmod(real, 0o644)
        return {"ok": True}

    def final_diff(self):
        """Unified diff of the final workspace against the pristine task view.

        The baseline excludes control-plane-only files (hidden/, meta.json)
        that are never seeded into a sandbox, so the diff reflects agent
        behaviour only. Output is byte-safe: workspace may contain binary
        test artifacts (pickles) that diff reports as binary-differ lines.
        """
        cmd = "diff -ruN --exclude=__pycache__ --exclude=hidden --exclude=meta.json %s %s" % (
            _q(self.pristine), _q(self.workspace)
        )
        r = subprocess.run(
            ["bash", "-c", cmd], stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=120,
        )
        return r.stdout.decode("utf-8", "replace")

    def changed_files(self):
        """(modified, added, removed) file lists vs the pristine task view."""
        modified, added, removed = [], [], []
        for dirpath, _d, filenames in os.walk(self.workspace):
            if "__pycache__" in dirpath:
                continue
            for fn in filenames:
                if fn.endswith(".pyc"):
                    continue
                full = os.path.join(dirpath, fn)
                rel = os.path.relpath(full, self.workspace)
                orig = os.path.join(self.pristine, rel)
                if not os.path.exists(orig):
                    added.append(rel)
                elif common.sha256_file(full) != common.sha256_file(orig):
                    modified.append(rel)
        for dirpath, _d, filenames in os.walk(self.pristine):
            if "__pycache__" in dirpath or "hidden" in dirpath.split(os.sep):
                continue
            for fn in filenames:
                if fn.endswith(".pyc") or fn == "meta.json":
                    continue
                rel = os.path.relpath(os.path.join(dirpath, fn), self.pristine)
                if not os.path.exists(os.path.join(self.workspace, rel)):
                    removed.append(rel)
        return modified, added, removed

    def archive(self, dest_path):
        os.makedirs(os.path.dirname(dest_path), exist_ok=True)
        r = subprocess.run(
            ["bash", "-c", "tar czf %s -C %s ." % (_q(dest_path), _q(self.workspace))],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120,
        )
        return r.returncode == 0

    def kill_leftovers(self):
        try:
            _run(["pkill", "-9", "-u", self.user], timeout=10)
        except Exception:
            pass

    def release(self):
        self.kill_leftovers()
        try:
            shutil.rmtree(self.base)
        except Exception:
            _run(["bash", "-c", "rm -rf %s" % _q(self.base)], timeout=30)
        release_cand_slot(self.slot_idx)


def _q(path):
    return "'" + str(path).replace("'", "'\\''") + "'"
