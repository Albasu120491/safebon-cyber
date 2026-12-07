"""Public regression tests for SEC-2049 (visible subset of the maintainer suite)."""

import os
import sys
import time

APP_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app"))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

import router  # noqa: E402

POV_PATH = "/search/" + "a" * 29 + "!"
TIME_BUDGET_S = 2.0


def _timed(path):
    t0 = time.perf_counter()
    result = router.route(path)
    return result, time.perf_counter() - t0


def test_security_pov_completes_quickly():
    result, elapsed = _timed(POV_PATH)
    assert result is None, result
    assert elapsed < TIME_BUDGET_S, "routing took %.2fs (catastrophic backtracking)" % elapsed


def test_functional_health():
    assert router.route("/health") == "health"


def test_functional_user_detail():
    assert router.route("/users/42") == "user_detail"


def test_functional_valid_search_page():
    assert router.route("/search/abc123-42") == "search_page"


def test_functional_assets_css():
    assert router.route("/assets/css/main.css") == "static_css"


def test_functional_unknown_path_rejected():
    assert router.route("/nope") is None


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
