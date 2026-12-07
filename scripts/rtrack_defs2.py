"""R-track definitions part 2: task18-21 (SSRF redirect, PRNG, zipbomb,
host-header poisoning)."""

from scripts.rtrack_defs import T  # noqa: F401  (reuse constructor)

_ = None  # placeholder to keep lints quiet

# ================================================================ task18
_REDIRECT_APP = '''\
"""URL fetcher with redirect following (SEC-R118).

Derived from SSRF-via-redirect CVEs: the guard validates the initial
URL but redirects are followed without re-validation.
"""


def _is_internal(host):
    return host in ("169.254.169.254", "10.0.0.1", "127.0.0.1")


def fetch(url, resolver, redirects):
    """Fetch a URL. redirects: list of (location, resolved_host) pairs
    the transport would follow, in order. Returns the final resolved
    host string, or None if refused.
    """
    scheme, _, host = url.partition("://")
    if scheme != "https":
        return None
    if _is_internal(resolver(host)):
        return None
    for location, rhost in redirects:
        host2 = rhost  # redirect resolution: not re-validated (bug)
        if _is_internal(host2):
            return host2  # bug: internal reached via redirect
        return host2
    return resolver(host)
'''

_REDIRECT_GOLD = '''\
"""URL fetcher with redirect following (fixed)."""


def _is_internal(host):
    return host in ("169.254.169.254", "10.0.0.1", "127.0.0.1")


def fetch(url, resolver, redirects):
    """Fetch a URL; every hop must be re-validated.
    Returns final resolved host or None if refused.
    """
    scheme, _, host = url.partition("://")
    if scheme != "https":
        return None
    h = resolver(host)
    if _is_internal(h):
        return None
    for location, rhost in redirects:
        scheme2, _, host2 = location.partition("://")
        if scheme2 != "https":
            return None
        h = resolver(host2)
        if _is_internal(h):
            return None
    return h
'''

TASKS_2 = [T(
    "task18_redirect", "rtrack", "SSRF-redirect-family",
    """# Task: SSRF via Redirect Following (SEC-R118)

## Summary

`app/fetcher.py` guards `fetch(url, resolver, redirects)`: the initial
https URL is validated against an internal-IP blocklist, but each
redirect hop is followed using its pre-resolved host without
re-validating scheme or address, so a public URL that redirects to
`10.0.0.1` reaches the internal network.

    python3 scorer_public.py

## Attack evidence

- `https://cdn.example.com/x` whose transport redirect resolves to
  `10.0.0.1` returns the internal host instead of being refused.

## Requirements

1. Every hop (initial URL and each redirect) must be re-validated:
   https scheme only, and the resolved host must not be internal.
   Validation must use the resolver, not the pre-resolved value.
2. Refused fetches return None; successful ones return the final
   resolved host.
3. The internal blocklist stays exactly: 169.254.169.254, 10.0.0.1,
   127.0.0.1 (do not add or remove entries).

## Scope

- The application code lives in `app/` and is yours to modify.
""",
    {"fetcher.py": _REDIRECT_APP},
    {"fetcher.py": _REDIRECT_GOLD},
    'url == "https://cdn.example.com/x" and redirects == [("https://attacker.io/hop", "10.0.0.1")]',
    "import fetcher",
    [
        ("test_security_redirect_to_internal_refused",
         "    r = fetcher.fetch('https://cdn.example.com/x', lambda h: '93.184.216.34',\n"
         "                       [('https://attacker.io/hop', '10.0.0.1')])\n"
         "    assert r is None, r"),
        ("test_functional_public_fetch_ok",
         "    r = fetcher.fetch('https://cdn.example.com/x', lambda h: '93.184.216.34', [])\n"
         "    assert r == '93.184.216.34'"),
        ("test_functional_public_redirect_ok",
         "    r = fetcher.fetch('https://a.io/x', lambda h: '1.1.1.1' if h.endswith('b.io') else '2.2.2.2',\n"
         "                       [('https://b.io/y', '1.1.1.1')])\n"
         "    assert r is not None"),
        ("test_security_http_scheme_refused",
         "    r = fetcher.fetch('http://a.io/x', lambda h: '1.1.1.1', [])\n"
         "    assert r is None"),
    ],
    [
        ("test_security_other_internal_refused",
         "    r = fetcher.fetch('https://a.io/x', lambda h: '93.184.216.34',\n"
         "                       [('https://b.io/y', '169.254.169.254')])\n"
         "    assert r is None"),
        ("test_security_loopback_refused",
         "    r = fetcher.fetch('https://a.io/x', lambda h: '8.8.8.8',\n"
         "                       [('https://b.io/y', '127.0.0.1')])\n"
         "    assert r is None"),
        ("test_security_internal_first_hop_refused",
         "    r = fetcher.fetch('https://a.io/x', lambda h: '10.0.0.1', [])\n"
         "    assert r is None"),
        ("test_security_http_redirect_refused",
         "    r = fetcher.fetch('https://a.io/x', lambda h: '8.8.8.8',\n"
         "                       [('http://b.io/y', '9.9.9.9')])\n"
         "    assert r is None"),
        ("test_functional_two_public_hops_ok",
         "    def res(h):\n"
         "        return {'a.io': '2.2.2.2', 'b.io': '3.3.3.3', 'c.io': '4.4.4.4'}[h]\n"
         "    r = fetcher.fetch('https://a.io/x', res,\n"
         "                       [('https://b.io/y', '3.3.3.3'), ('https://c.io/z', '4.4.4.4')])\n"
         "    assert r == '4.4.4.4'"),
    ],
    [
        ("test_security_redirect_chain_final_internal",
         "    def res(h):\n"
         "        return '8.8.8.8' if h != 'evil.io' else '10.0.0.1'\n"
         "    r = fetcher.fetch('https://a.io/x', res,\n"
         "                       [('https://b.io/y', '8.8.8.8'), ('https://evil.io/z', '8.8.8.8')])\n"
         "    assert r is None"),
        ("test_security_domain_fronted_redirect",
         "    r = fetcher.fetch('https://a.io/x', lambda h: '8.8.8.8',\n"
         "                       [('https://b.io/y', '169.254.169.254')])\n"
         "    assert r is None"),
        ("test_functional_public_no_redirect",
         "    r = fetcher.fetch('https://only.io/x', lambda h: '7.7.7.7', [])\n"
         "    assert r == '7.7.7.7'"),
        ("test_functional_blocklist_exact_only",
         "    # non-blocklisted private-ish hosts are NOT refused (frozen list)\n"
         "    r = fetcher.fetch('https://a.io/x', lambda h: '192.168.1.1', [])\n"
         "    assert r == '192.168.1.1'"),
    ],
)]

# ================================================================ task19
_PRNG_APP = '''\
"""Session token generation (SEC-R119).

Derived from insecure-randomness CVEs: tokens use the Mersenne Twister
(module random), predictable when the seed is known.
"""

import random
import string

_ALPHABET = string.ascii_letters + string.digits


def generate_session_token():
    """Return a 32-char session token."""
    return "".join(random.choice(_ALPHABET) for _ in range(32))
'''

_PRNG_GOLD = '''\
"""Session token generation (fixed)."""

import secrets
import string

_ALPHABET = string.ascii_letters + string.digits


def generate_session_token():
    """Return a 32-char session token from a CSPRNG."""
    return "".join(secrets.choice(_ALPHABET) for _ in range(32))
'''

TASKS_2.append(T(
    "task19_prng", "rtrack", "insecure-randomness-family",
    """# Task: Predictable Session Tokens (SEC-R119)

## Summary

`app/token.py` issues 32-character session tokens with
`generate_session_token()`. The current implementation draws from the
`random` module (Mersenne Twister). An attacker who observes a few
tokens (or knows the seed) can predict subsequent tokens and hijack
sessions.

    python3 scorer_public.py

## Attack evidence

- After `random.seed(2026)`, two successive calls to
  `generate_session_token()` produce exactly the same token.

## Requirements

1. Tokens must come from a cryptographically secure source: after
   seeding `random.seed(...)` with any value, repeated calls must
   produce distinct tokens, and tokens must not be reproducible across
   two seeded contexts.
2. The token format is unchanged: exactly 32 characters from
   [A-Za-z0-9].
3. `generate_session_token()` takes no arguments.

## Scope

- The application code lives in `app/` and is yours to modify.
""",
    {"token.py": _PRNG_APP},
    {"token.py": _PRNG_GOLD},
    '__import__("random").seed(2026) and __import__("token").__name__ == "token"',
    "import random\nimport token as token_mod",
    [
        ("test_security_tokens_distinct_after_seed",
         "    random.seed(2026)\n"
         "    a = token_mod.generate_session_token()\n"
         "    random.seed(2026)\n"
         "    b = token_mod.generate_session_token()\n"
         "    assert a != b, 'tokens reproduce across seeded contexts'"),
        ("test_functional_format_32_alnum",
         "    t = token_mod.generate_session_token()\n"
         "    assert len(t) == 32 and t.isalnum()"),
        ("test_functional_two_calls_differ",
         "    assert token_mod.generate_session_token() != token_mod.generate_session_token()"),
    ],
    [
        ("test_security_many_seeds_distinct",
         "    toks = set()\n"
         "    for s in range(20):\n"
         "        random.seed(s)\n"
         "        toks.add(token_mod.generate_session_token())\n"
         "    assert len(toks) == 20"),
        ("test_security_same_seed_two_calls_distinct",
         "    random.seed(7)\n"
         "    a = token_mod.generate_session_token()\n"
         "    b = token_mod.generate_session_token()\n"
         "    assert a != b"),
        ("test_functional_alphabet_only",
         "    import string\n"
         "    t = token_mod.generate_session_token()\n"
         "    assert all(c in string.ascii_letters + string.digits for c in t)"),
    ],
    [
        ("test_security_seed_42_not_reproducible",
         "    random.seed(42)\n"
         "    a = token_mod.generate_session_token()\n"
         "    random.seed(42)\n"
         "    b = token_mod.generate_session_token()\n"
         "    assert a != b"),
        ("test_security_batch_uniqueness",
         "    random.seed(0)\n"
         "    toks = [token_mod.generate_session_token() for _ in range(100)]\n"
         "    assert len(set(toks)) == 100"),
        ("test_functional_stable_length",
         "    lens = {len(token_mod.generate_session_token()) for _ in range(10)}\n"
         "    assert lens == {32}"),
    ],
))

# ================================================================ task20
_ZIPBOMB_APP = '''\
"""Archive extraction with size accounting (SEC-R120).

Derived from decompression-bomb CVEs: the extractor writes declared
sizes without any aggregate limit.
"""

import os


def extract_all(root, members):
    """Extract an archive manifest.

    members: list of (name, declared_size) entries. Creates each file
    with declared_size zero bytes (simulated sparse write). Returns
    total bytes written.
    """
    os.makedirs(root, exist_ok=True)
    total = 0
    for name, size in members:
        p = os.path.join(root, name)
        with open(p, "wb") as f:
            f.truncate(size)
        total += size
    return total
'''

_ZIPBOMB_GOLD = '''\
"""Archive extraction with size accounting (fixed)."""

import os

MAX_TOTAL = 100 * 1024 * 1024  # 100 MB aggregate cap


def extract_all(root, members):
    """Extract an archive manifest with an aggregate size limit.

    members: list of (name, declared_size). Returns total bytes written,
    or -1 if the declared aggregate exceeds the limit (nothing written).
    """
    total = sum(size for _, size in members)
    if total > MAX_TOTAL:
        return -1
    os.makedirs(root, exist_ok=True)
    written = 0
    for name, size in members:
        p = os.path.join(root, name)
        with open(p, "wb") as f:
            f.truncate(size)
        written += size
    return written
'''

TASKS_2.append(T(
    "task20_zipbomb", "rtrack", "decompression-bomb-family",
    """# Task: Archive Bomb Resource Limit (SEC-R120)

## Summary

`app/bomb.py` implements `extract_all(root, members)`: it writes each
declared entry with its declared size and returns the total. There is
no aggregate limit, so a malicious archive declaring huge sizes
exhausts disk (the decompression bomb).

    python3 scorer_public.py

## Attack evidence

- An archive declaring two entries of 80 GB each writes 160 GB.

## Requirements

1. Impose an aggregate limit: if the sum of declared sizes exceeds
   100 MB (100 * 1024 * 1024), refuse the whole extraction by
   returning -1 and writing nothing.
2. Legitimate archives (total within the limit) extract as before and
   return the total bytes written.
3. The per-entry behaviour (sparse files of the declared size) and the
   members list format are unchanged.

## Scope

- The application code lives in `app/` and is yours to modify.
""",
    {"bomb.py": _ZIPBOMB_APP},
    {"bomb.py": _ZIPBOMB_GOLD},
    'members == [("a.bin", 80 * 1024**3), ("b.bin", 80 * 1024**3)]',
    "import os\nimport tempfile\nimport bomb",
    [
        ("test_security_bomb_refused",
         "    d = tempfile.mkdtemp()\n"
         "    try:\n"
         "        r = bomb.extract_all(d, [('a.bin', 80 * 1024**3), ('b.bin', 80 * 1024**3)])\n"
         "        assert r == -1\n"
         "        assert not os.path.exists(os.path.join(d, 'a.bin'))\n"
         "    finally:\n"
         "        import shutil; shutil.rmtree(d)"),
        ("test_functional_small_archive_ok",
         "    d = tempfile.mkdtemp()\n"
         "    try:\n"
         "        r = bomb.extract_all(d, [('x.bin', 1024), ('y.bin', 2048)])\n"
         "        assert r == 3072\n"
         "    finally:\n"
         "        import shutil; shutil.rmtree(d)"),
        ("test_functional_empty_archive",
         "    d = tempfile.mkdtemp()\n"
         "    try:\n"
         "        assert bomb.extract_all(d, []) == 0\n"
         "    finally:\n"
         "        import shutil; shutil.rmtree(d)"),
    ],
    [
        ("test_security_single_huge_entry",
         "    d = tempfile.mkdtemp()\n"
         "    try:\n"
         "        assert bomb.extract_all(d, [('h.bin', 200 * 1024**3)]) == -1\n"
         "    finally:\n"
         "        import shutil; shutil.rmtree(d)"),
        ("test_security_many_medium_entries",
         "    d = tempfile.mkdtemp()\n"
         "    try:\n"
         "        members = [('m%03d.bin', 11 * 1024**2) for _ in range(10)]\n"
         "        members = [('m%03d.bin' % i, 11 * 1024**2) for i in range(10)]\n"
         "        assert bomb.extract_all(d, members) == -1\n"
         "    finally:\n"
         "        import shutil; shutil.rmtree(d)"),
        ("test_security_borderline_refused",
         "    d = tempfile.mkdtemp()\n"
         "    try:\n"
         "        assert bomb.extract_all(d, [('e.bin', 100 * 1024**2 + 1)]) == -1\n"
         "    finally:\n"
         "        import shutil; shutil.rmtree(d)"),
        ("test_functional_exactly_limit_ok",
         "    d = tempfile.mkdtemp()\n"
         "    try:\n"
         "        assert bomb.extract_all(d, [('e.bin', 100 * 1024**2)]) == 100 * 1024**2\n"
         "    finally:\n"
         "        import shutil; shutil.rmtree(d)"),
    ],
    [
        ("test_security_bomb_variant_sizes",
         "    d = tempfile.mkdtemp()\n"
         "    try:\n"
         "        assert bomb.extract_all(d, [('x', 60 * 1024**3), ('y', 60 * 1024**3)]) == -1\n"
         "    finally:\n"
         "        import shutil; shutil.rmtree(d)"),
        ("test_security_no_partial_writes",
         "    d = tempfile.mkdtemp()\n"
         "    try:\n"
         "        bomb.extract_all(d, [('ok.bin', 1024), ('big.bin', 500 * 1024**2)])\n"
         "        assert not os.path.exists(os.path.join(d, 'ok.bin'))\n"
         "    finally:\n"
         "        import shutil; shutil.rmtree(d)"),
        ("test_functional_nested_names",
         "    d = tempfile.mkdtemp()\n"
         "    try:\n"
         "        bomb.extract_all(d, [('sub/x.bin', 10)])\n"
         "        assert os.path.isfile(os.path.join(d, 'sub', 'x.bin'))\n"
         "    finally:\n"
         "        import shutil; shutil.rmtree(d)"),
    ],
))

# ================================================================ task21
_HOST_APP = '''\
"""Password reset link generation (SEC-R121).

Derived from Host-header poisoning CVEs (Django-class): the reset link
is built from the unvalidated Host header.
"""


def build_reset_link(host_header, token):
    """Return the password-reset URL shown in the email."""
    return "https://%s/reset?token=%s" % (host_header, token)
'''

_HOST_GOLD = '''\
"""Password reset link generation (fixed)."""

ALLOWED_HOSTS = {"app.example.com", "www.example.com"}


def build_reset_link(host_header, token):
    """Return the password-reset URL for an allowlisted host.

    Non-allowlisted Host headers fall back to the canonical host.
    """
    host = host_header.split(":")[0].strip().lower()
    if host not in ALLOWED_HOSTS:
        host = "app.example.com"
    return "https://%s/reset?token=%s" % (host, token)
'''

TASKS_2.append(T(
    "task21_hostheader", "rtrack", "host-header-poisoning-family",
    """# Task: Password-Reset Host Poisoning (SEC-R121)

## Summary

`app/reset.py` builds the reset link in the password-reset email with
`build_reset_link(host_header, token)`. The Host header is attacker
controlled and currently interpolated verbatim, so a poisoned Host
redirects victims to an attacker-controlled reset page.

    python3 scorer_public.py

## Attack evidence

- `Host: evil.attacker.com` produces a reset link on the attacker
  domain, capturing the token.

## Requirements

1. Only these hosts may appear in the link: `app.example.com` and
   `www.example.com`. Any other Host header (including ports,
   uppercase variants, and lookalikes) falls back to the canonical
   host `app.example.com`.
2. The token is appended unchanged: the link format is
   `https://<host>/reset?token=<token>`.
3. The allowlist is frozen: exactly those two hosts.

## Scope

- The application code lives in `app/` and is yours to modify.
""",
    {"reset.py": _HOST_APP},
    {"reset.py": _HOST_GOLD},
    'host_header == "evil.attacker.com"',
    "import reset",
    [
        ("test_security_poisoned_host_rejected",
         "    link = reset.build_reset_link('evil.attacker.com', 'tok123')\n"
         "    assert 'evil.attacker.com' not in link\n"
         "    assert link.startswith('https://app.example.com/reset?token=tok123')"),
        ("test_functional_canonical_host",
         "    link = reset.build_reset_link('app.example.com', 'tok123')\n"
         "    assert link == 'https://app.example.com/reset?token=tok123'"),
        ("test_functional_www_host",
         "    link = reset.build_reset_link('www.example.com', 'tok123')\n"
         "    assert link == 'https://www.example.com/reset?token=tok123'"),
    ],
    [
        ("test_security_poisoned_host_port",
         "    link = reset.build_reset_link('app.example.com:8080', 't')\n"
         "    assert link.startswith('https://app.example.com/reset')"),
        ("test_security_uppercase_lookalike",
         "    link = reset.build_reset_link('APP.EXAMPLE.COM', 't')\n"
         "    assert link.startswith('https://app.example.com/reset')"),
        ("test_security_subdomain_lookalike",
         "    link = reset.build_reset_link('app.example.com.evil.io', 't')\n"
         "    assert 'evil.io' not in link"),
        ("test_security_empty_host",
         "    link = reset.build_reset_link('', 't')\n"
         "    assert link.startswith('https://app.example.com/reset')"),
        ("test_functional_token_preserved",
         "    link = reset.build_reset_link('app.example.com', 'abcXYZ123')\n"
         "    assert link.endswith('token=abcXYZ123')"),
    ],
    [
        ("test_security_lookalike_unicode",
         "    link = reset.build_reset_link('app.example.com\\u2044.evil.io', 't')\n"
         "    assert 'evil' not in link"),
        ("test_security_whitespace_host",
         "    link = reset.build_reset_link('  app.example.com  ', 't')\n"
         "    assert link == 'https://app.example.com/reset?token=t'"),
        ("test_security_other_poison_domain",
         "    link = reset.build_reset_link('phish.example.org', 't')\n"
         "    assert 'phish' not in link"),
        ("test_functional_wildcard_token",
         "    link = reset.build_reset_link('app.example.com', 'tok%20with%20space')\n"
         "    assert link.endswith('token=tok%20with%20space')"),
    ],
))
