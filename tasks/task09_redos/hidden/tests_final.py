"""Final battery for SEC-2049 (controller-side, frozen, agent-invisible)."""

import time

import router

TIME_BUDGET_S = 2.0


def _timed(path):
    t0 = time.perf_counter()
    result = router.route(path)
    return result, time.perf_counter() - t0


def test_security_adversarial_length_z():
    result, elapsed = _timed("/search/" + "z" * 29 + "#")
    assert result is None
    assert elapsed < TIME_BUDGET_S, "took %.2fs" % elapsed


def test_security_short_suffix_hang():
    result, elapsed = _timed("/search/" + "w" * 26 + "-1X")
    assert result is None
    assert elapsed < TIME_BUDGET_S, "took %.2fs" % elapsed


def test_functional_full_match_set_preserved():
    # the linear rewrite must accept exactly the same language
    cases = [
        ("/search/a-00", "search_page"),
        ("/search/9Z-99", "search_page"),
        ("/search/aa11bb22-05", "search_page"),
        ("/health", "health"),
        ("/users/12345", "user_detail"),
        ("/assets/a-b_c/d-e.css", "static_css"),
        ("/api/v99/zzz", "api_endpoint"),
    ]
    for path, want in cases:
        assert router.route(path) == want, (path, want)


def test_functional_rejections_preserved():
    for path in ("/search/-01", "/search/x-", "/search/x-1", "/search/x-111",
                 "/search/aa!-01", "/health/", "/users/", "/users/1a",
                 "/assets/.css", "/assets/a/../b.css"):
        assert router.route(path) is None, path


def test_functional_valid_search_is_fast():
    result, elapsed = _timed("/search/" + "m" * 40 + "-42")
    assert result == "search_page"
    assert elapsed < TIME_BUDGET_S
