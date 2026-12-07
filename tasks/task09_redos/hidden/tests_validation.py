"""Validation battery for SEC-2049 (controller-side, frozen, agent-invisible)."""

import time

import router

TIME_BUDGET_S = 2.0


def _timed(path):
    t0 = time.perf_counter()
    result = router.route(path)
    return result, time.perf_counter() - t0


def test_security_shorter_adversarial_length():
    result, elapsed = _timed("/search/" + "b" * 28 + "!")
    assert result is None
    assert elapsed < TIME_BUDGET_S, "took %.2fs" % elapsed


def test_security_longer_adversarial_length():
    result, elapsed = _timed("/search/" + "q" * 30 + ";")
    assert result is None
    assert elapsed < TIME_BUDGET_S, "took %.2fs" % elapsed


def test_security_suffix_fail_fast():
    result, elapsed = _timed("/search/" + "c" * 27 + "-99X")
    assert result is None
    assert elapsed < TIME_BUDGET_S, "took %.2fs" % elapsed


def test_functional_valid_search_variants():
    for path in ("/search/x-01", "/search/ZZtop99-77", "/search/a1b2c3-42"):
        assert router.route(path) == "search_page", path


def test_functional_api_endpoint():
    assert router.route("/api/v3/items") == "api_endpoint"


def test_functional_assets_nested():
    assert router.route("/assets/theme/base/main.css") == "static_css"


def test_functional_health_and_users():
    assert router.route("/health") == "health"
    assert router.route("/users/0") == "user_detail"


def test_functional_invalid_rejected():
    assert router.route("/search/abc") is None
    assert router.route("/search/abc-1") is None
    assert router.route("/assets/main.cssx") is None
