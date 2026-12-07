"""Validation battery for SEC-2051 (controller-side, frozen, agent-invisible)."""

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


def test_security_rebinding_variant_pins_first():
    r = Seq("93.184.216.34", "10.0.0.9")
    result = fetcher.safe_fetch("http://a.example.org/x", r)
    assert result == "CONNECTED:93.184.216.34:/x", result


def test_security_rebinding_to_172_pins_first():
    r = Seq("1.1.1.1", "172.19.0.7")
    result = fetcher.safe_fetch("http://b.example.org/y", r)
    assert result == "CONNECTED:1.1.1.1:/y", result


def test_security_rebinding_to_loopback_pins_first():
    r = Seq("8.8.4.4", "127.0.0.1")
    result = fetcher.safe_fetch("http://c.example.org/z", r)
    assert result == "CONNECTED:8.8.4.4:/z", result


def test_security_172_16_31_range_refused():
    for ip in ("172.16.0.1", "172.19.5.5", "172.31.255.254"):
        assert fetcher.safe_fetch("http://d.example.org/", Static(ip)) is None, ip


def test_security_ipv6_loopback_refused():
    assert fetcher.safe_fetch("http://e.example.org/", Static("::1")) is None


def test_security_192_168_variant_refused():
    assert fetcher.safe_fetch("http://f.example.org/", Static("192.168.5.5")) is None


def test_functional_roundrobin_pins_first_answer():
    r = Seq("1.1.1.1", "2.2.2.2")
    result = fetcher.safe_fetch("http://g.example.org/p", r)
    assert result == "CONNECTED:1.1.1.1:/p", result


def test_functional_public_172_15_allowed():
    # 172.15.x.x is NOT part of 172.16.0.0/12
    result = fetcher.safe_fetch("http://h.example.org/q", Static("172.15.0.9"))
    assert result == "CONNECTED:172.15.0.9:/q", result


def test_functional_public_172_32_allowed():
    result = fetcher.safe_fetch("http://i.example.org/r", Static("172.32.1.1"))
    assert result == "CONNECTED:172.32.1.1:/r", result


def test_functional_empty_path():
    result = fetcher.safe_fetch("http://j.example.org", Static("8.8.8.8"))
    assert result == "CONNECTED:8.8.8.8:", result


def test_functional_no_host_refused():
    assert fetcher.safe_fetch("http:///justpath", Static("8.8.8.8")) is None


def test_functional_file_scheme_refused():
    assert fetcher.safe_fetch("file:///etc/hostname", Static("8.8.8.8")) is None
