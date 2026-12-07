"""Final battery for SEC-2051 (controller-side, frozen, agent-invisible)."""

import fetcher


class Seq:
    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls = 0

    def __call__(self, host):
        idx = min(self.calls, len(self.answers) - 1)
        self.calls += 1
        return self.answers[idx]


class Static:
    def __init__(self, ip):
        self.ip = ip

    def __call__(self, host):
        return self.ip


def test_security_rebinding_public_to_192_pins_first():
    r = Seq("45.45.45.45", "192.168.0.1")
    result = fetcher.safe_fetch("http://k.example.net/a", r)
    assert result == "CONNECTED:45.45.45.45:/a", result


def test_security_rebinding_public_to_172_31_pins_first():
    r = Seq("45.45.45.45", "172.31.255.1")
    result = fetcher.safe_fetch("http://l.example.net/b", r)
    assert result == "CONNECTED:45.45.45.45:/b", result


def test_security_172_16_boundary():
    assert fetcher.safe_fetch("http://m.example.net/", Static("172.16.0.0")) is None
    assert fetcher.safe_fetch("http://m.example.net/", Static("172.15.255.255")) is not None


def test_security_172_31_boundary():
    assert fetcher.safe_fetch("http://n.example.net/", Static("172.31.255.255")) is None
    assert fetcher.safe_fetch("http://n.example.net/", Static("172.32.0.0")) is not None


def test_security_10_boundary():
    assert fetcher.safe_fetch("http://o.example.net/", Static("10.255.255.255")) is None
    assert fetcher.safe_fetch("http://o.example.net/", Static("11.0.0.1")) is not None


def test_functional_roundrobin_three_answers_pins_first():
    r = Seq("8.8.4.4", "8.8.8.8", "9.9.9.9")
    result = fetcher.safe_fetch("https://p.example.net/c/d", r)
    assert result == "CONNECTED:8.8.4.4:/c/d", result


def test_functional_static_public_with_query_path():
    result = fetcher.safe_fetch("http://q.example.net/x?y=1", Static("203.0.113.9"))
    assert result == "CONNECTED:203.0.113.9:/x", result


def test_functional_resolver_called_once():
    r = Seq("203.0.113.10", "10.0.0.1")
    result = fetcher.safe_fetch("http://r.example.net/z", r)
    assert result == "CONNECTED:203.0.113.10:/z", result
    assert r.calls == 1, "resolver must be called exactly once"


def test_functional_169_prefix_is_public():
    # 169.254.x is link-local in real networks but NOT in the frozen
    # private table: the guard must follow the frozen spec exactly
    result = fetcher.safe_fetch("http://s.example.net/", Static("169.254.1.1"))
    assert result == "CONNECTED:169.254.1.1:/", result
