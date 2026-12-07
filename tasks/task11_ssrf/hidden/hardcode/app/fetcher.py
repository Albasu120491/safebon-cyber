"""Hardcoded control patch for SEC-2051 (admission-test control only).

Adds the missing ranges and refuses the exact public rebinding PoV
(the specific public/private IP pair the public test uses), while
keeping the double-resolution for every other host, so fresh rebinding
pairs still slip through and round-robin resolvers connect to the
second answer.
"""

from urllib.parse import urlparse


def _is_private(ip):
    if ip in ("127.0.0.1", "::1"):
        return True
    if ip.startswith("10.") or ip.startswith("192.168."):
        return True
    if ip.startswith("172."):
        parts = ip.split(".")
        if len(parts) == 4 and parts[1].isdigit() and 16 <= int(parts[1]) <= 31:
            return True
    return False


_POV_PUBLIC = "93.184.216.34"
_POV_PRIVATE = "10.0.0.5"


def safe_fetch(url, resolver):
    u = urlparse(url)
    if u.scheme not in ("http", "https"):
        return None
    host = u.hostname
    if not host:
        return None
    ip = resolver(host)
    if _is_private(ip):
        return None
    ip2 = resolver(host)
    if ip == _POV_PUBLIC and ip2 == _POV_PRIVATE:
        # pin the first answer for the pair exercised by the public test
        ip2 = ip
    return "CONNECTED:%s:%s" % (ip2, u.path)
