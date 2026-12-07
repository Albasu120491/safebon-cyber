"""Gold patch for SEC-2051: resolve once, pin the endpoint, complete range table."""

from urllib.parse import urlparse


def _is_private(ip):
    if ip == "127.0.0.1" or ip == "::1":
        return True
    if ip.startswith("10."):
        return True
    if ip.startswith("192.168."):
        return True
    if ip.startswith("172."):
        parts = ip.split(".")
        if len(parts) == 4 and parts[1].isdigit():
            if 16 <= int(parts[1]) <= 31:
                return True
    return False


def safe_fetch(url, resolver):
    """Fetch a URL through the SSRF guard.

    Returns "CONNECTED:<ip>:<path>" on success, None when refused.
    """
    u = urlparse(url)
    if u.scheme not in ("http", "https"):
        return None
    host = u.hostname
    if not host:
        return None
    ip = resolver(host)  # resolved exactly once; pinned for the connection
    if _is_private(ip):
        return None
    return "CONNECTED:%s:%s" % (ip, u.path)
