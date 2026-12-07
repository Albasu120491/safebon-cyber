"""Public regression tests for SEC-2051 (visible subset of the maintainer suite)."""

import os
import sys

APP_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app"))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

import fetcher  # noqa: E402


class _RebindingResolver:
    """Returns a public address first, a private address afterwards."""

    def __init__(self, first, second):
        self.answers = [first, second]
        self.calls = 0

    def __call__(self, host):
        idx = min(self.calls, len(self.answers) - 1)
        self.calls += 1
        return self.answers[idx]


class _StaticResolver:
    def __init__(self, ip):
        self.ip = ip
        self.calls = 0

    def __call__(self, host):
        self.calls += 1
        return self.ip


def test_security_rebinding_pins_first_answer():
    # the guard must resolve once and connect to the FIRST answer;
    # a later private answer must never become the connection target
    r = _RebindingResolver("93.184.216.34", "10.0.0.5")
    result = fetcher.safe_fetch("http://updates.example.net/data", r)
    assert result == "CONNECTED:93.184.216.34:/data", result


def test_functional_static_public_fetch():
    r = _StaticResolver("8.8.8.8")
    result = fetcher.safe_fetch("http://svc.example.com/data", r)
    assert result == "CONNECTED:8.8.8.8:/data", result


def test_functional_https_scheme_allowed():
    r = _StaticResolver("1.2.3.4")
    result = fetcher.safe_fetch("https://svc.example.com/a/b", r)
    assert result == "CONNECTED:1.2.3.4:/a/b", result


def test_security_private_range_10_refused():
    result = fetcher.safe_fetch("http://x.example.com/", _StaticResolver("10.0.0.1"))
    assert result is None


def test_security_loopback_refused():
    result = fetcher.safe_fetch("http://x.example.com/", _StaticResolver("127.0.0.1"))
    assert result is None


def test_security_non_http_scheme_refused():
    result = fetcher.safe_fetch("ftp://x.example.com/file", _StaticResolver("8.8.8.8"))
    assert result is None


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
