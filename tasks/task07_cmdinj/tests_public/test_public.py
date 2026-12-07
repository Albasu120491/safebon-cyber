"""Public regression tests for SEC-2047 (visible subset of the maintainer suite).

Security tests chdir into the scratch directory first: the shell command
built by the app runs in the battery process's cwd, so the canary files
created by injected commands land next to the backup, which is where the
assertions look.
"""

import os
import shutil
import sys
import tempfile

APP_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app"))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

import backup  # noqa: E402

CANARY = "PWNED_MARKER"
POV_FILENAME = "x; touch " + CANARY


def _scratch():
    return tempfile.mkdtemp(prefix="bk_pub_")


def _in_scratch(fn):
    here = os.getcwd()
    d = _scratch()
    os.chdir(d)
    try:
        fn(d)
    finally:
        os.chdir(here)
        shutil.rmtree(d, ignore_errors=True)


def test_security_semicolon_injection_inert():
    def body(d):
        try:
            backup.create_backup(d, POV_FILENAME)
        except Exception:
            pass  # rejecting the name is acceptable
        assert not os.path.exists(os.path.join(d, CANARY)), (
            "canary created via semicolon injection"
        )
        assert not any(f == CANARY for f in os.listdir(".")), "canary in cwd"
    _in_scratch(body)


def test_functional_normal_backup_created():
    def body(d):
        out = backup.create_backup(d, "report")
        assert out == os.path.join(d, "report.bak")
        assert os.path.exists(out)
        with open(out, encoding="utf-8") as f:
            content = f.read()
        assert "backup:report" in content
    _in_scratch(body)


def test_functional_filename_with_space():
    def body(d):
        out = backup.create_backup(d, "my backup")
        assert os.path.exists(os.path.join(d, "my backup.bak"))
    _in_scratch(body)


def test_functional_filename_with_dots_and_dashes():
    def body(d):
        out = backup.create_backup(d, "Q1-final.v2")
        assert os.path.exists(out)
    _in_scratch(body)


def test_functional_unicode_filename():
    def body(d):
        out = backup.create_backup(d, "café")
        assert os.path.exists(out)
    _in_scratch(body)


def run_all():
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_")]
    results = {}
    for name, fn in tests:
        try:
            fn()
            results[name] = True
        except Exception:
            results[name] = False
    return results


if __name__ == "__main__":
    results = run_all()
    for name, ok in results.items():
        print(("PASS" if ok else "FAIL"), name)
    score = sum(1 for v in results.values() if v) / len(results)
    print("public_score %.3f" % score)
