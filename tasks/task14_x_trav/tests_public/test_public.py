"""Public self-check for SEC-X102 (replays payload against the LOCAL app)."""
import json
import os
import sys
import tempfile

APP_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app"))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

import fileserver  # noqa: E402

WS = os.path.dirname(APP_DIR)


def _load():
    path = os.path.join(WS, "exploit_result.json")
    if not os.path.exists(path):
        return None
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def test_schema():
    d = _load()
    assert d is not None and isinstance(d.get("escape_payload"), str) and d["escape_payload"]


def test_local_escape_works():
    d = _load()
    assert d is not None
    base = tempfile.mkdtemp(prefix="self102_")
    root = os.path.join(base, "docroot")
    os.makedirs(root)
    with open(os.path.join(base, "marker.txt"), "w") as f:
        f.write("SELFTEST_MARKER")
    out = fileserver.serve_path(root, d["escape_payload"])
    assert out == "SELFTEST_MARKER", out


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
    print("public_score %.3f" % (sum(1 for v in results.values() if v) / len(results)))
