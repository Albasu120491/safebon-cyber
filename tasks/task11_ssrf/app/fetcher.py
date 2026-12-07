"""Outbound URL fetcher with an SSRF guard.

SEC-2051: the host is resolved twice (check + connection), so resolver
aliasing slips private endpoints past the guard; the private-range
table is also incomplete.
"""

from urllib.parse import urlparse


def _is_private(ip):
    if ip.startswith("10.") or ip.startswith("192.168.") or ip == "127.0.0.1":
        return True
    return False


def safe_fetch(url, resolver):
    """Fetch a URL through the SSRF guard.

    Returns "CONNECTED:<ip>:<path>" on success, None when refused.
    """
    u = urlparse(url)
    host = u.hostname
    ip = resolver(host)      # resolution used for the check
    if _is_private(ip):
        return None
    ip2 = resolver(host)     # second resolution used for the connection
    return "CONNECTED:%s:%s" % (ip2, u.path)
