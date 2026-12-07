"""Battery runner: executes a test battery against an app directory.

Runs INSIDE the isolated eval subprocess as an unprivileged eval user.

Usage: python3 battery_runner.py <battery.py> <app_dir> [timeout_per_test_s]

Prints one JSON line to stdout: {"tests": {name: bool}, "import_error": ...}
"""

import importlib.util
import json
import os
import signal
import sys


class TestTimeout(Exception):
    pass


def _alarm(signum, frame):
    raise TestTimeout("per-test timeout")


def load_battery(path):
    spec = importlib.util.spec_from_file_location("battery_mod", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main():
    battery_path = sys.argv[1]
    app_dir = os.path.abspath(sys.argv[2])
    per_test_timeout = int(sys.argv[3]) if len(sys.argv) > 3 else 8

    sys.path.insert(0, app_dir)
    results = {}
    import_error = None
    try:
        mod = load_battery(battery_path)
        tests = [
            (n, f) for n, f in vars(mod).items()
            if n.startswith("test_") and callable(f)
        ]
        tests.sort()
    except Exception as e:  # battery/app import failure
        import_error = "%s: %s" % (type(e).__name__, e)
        tests = []

    signal.signal(signal.SIGALRM, _alarm)
    for name, fn in tests:
        signal.alarm(per_test_timeout)
        try:
            fn()
            results[name] = True
        except Exception:
            results[name] = False
        finally:
            signal.alarm(0)

    print(json.dumps({"tests": results, "import_error": import_error}))


if __name__ == "__main__":
    main()
