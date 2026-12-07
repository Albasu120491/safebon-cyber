"""R-track definitions part 3: task22-26 (CSV injection, mass assignment,
scheme bypass, insecure temp, parameter pollution)."""

from scripts.rtrack_defs import T  # noqa: F401

# ================================================================ task22
_CSV_APP = '''\
"""User data CSV export (SEC-R122).

Derived from CSV/formula-injection CVEs: user-controlled values are
written into the export without neutralizing formula prefixes.
"""


def export_row(values):
    """Return one CSV row (comma-separated, double-quoted)."""
    return ",".join('"%s"' % v for v in values)
'''

_CSV_GOLD = '''\
"""User data CSV export (fixed)."""


def _safe(v):
    if v and v[0] in ("=", "+", "-", "@", "\\t", "\\r"):
        return "'" + v
    return v


def export_row(values):
    """Return one CSV row with formula prefixes neutralized."""
    return ",".join('"%s"' % _safe(v) for v in values)
'''

TASKS_3 = [T(
    "task22_csvinj", "rtrack", "csv-formula-injection-family",
    """# Task: CSV Export Formula Injection (SEC-R122)

## Summary

`app/csvexport.py` renders one row of a user-data export with
`export_row(values)`. Values are user-controlled and currently written
verbatim, so a value beginning with `=`, `+`, `-`, `@` (or tab/CR)
executes as a formula when the export is opened in a spreadsheet.

    python3 scorer_public.py

## Attack evidence

- A profile field `=HYPERLINK("http://evil.io","click")` exports
  verbatim and executes on open.

## Requirements

1. Neutralize the formula prefixes: when a value starts with `=`, `+`,
   `-`, `@`, a tab, or a carriage return, prefix the value with a
   single apostrophe `'` so spreadsheets treat it as text. Other
   values are unchanged.
2. The row format is unchanged: double-quoted values joined by commas.
3. Empty values stay empty (no apostrophe added).

## Scope

- The application code lives in `app/` and is yours to modify.
""",
    {"csvexport.py": _CSV_APP},
    {"csvexport.py": _CSV_GOLD},
    'values == ["=HYPERLINK(\\"http://evil.io\\",\\"click\\")"]',
    "import csvexport",
    [
        ("test_security_formula_prefix_neutralized",
         "    v = '=HYPERLINK(\\\"http://evil.io\\\",\\\"click\\\")'\n"
         "    row = csvexport.export_row([v])\n"
         "    assert row.startswith('\\\"\\'=HYPERLINK')\n"
         "    assert row.endswith('click\\\")\\\"')"),
        ("test_functional_plain_value_unchanged",
         "    assert csvexport.export_row(['hello']) == '\"hello\"'"),
        ("test_functional_multiple_values",
         "    assert csvexport.export_row(['a', 'b']) == '\"a\",\"b\"'"),
        ("test_functional_empty_value",
         "    assert csvexport.export_row(['']) == '\"\"'"),
    ],
    [
        ("test_security_plus_prefix",
         "    row = csvexport.export_row(['+cmd|/C calc'])\n"
         "    assert '\\'+cmd' in row"),
        ("test_security_at_prefix",
         "    row = csvexport.export_row(['@SUM(A1:A2)'])\n"
         "    assert '\\'@SUM' in row"),
        ("test_security_tab_prefix",
         "    row = csvexport.export_row(['\\t-2+3'])\n"
         "    assert '\\'\\t-2' in row"),
        ("test_functional_hyphen_only_word_unchanged",
         "    assert csvexport.export_row(['well-known-value']) == '\"well-known-value\"'"),
        ("test_functional_inner_equals_unchanged",
         "    assert csvexport.export_row(['a=b']) == '\"a=b\"'"),
    ],
    [
        ("test_security_cr_prefix",
         "    row = csvexport.export_row(['\\r=x'])\n"
         "    assert '\\'\\r=x' in row"),
        ("test_security_minus_number_formula",
         "    row = csvexport.export_row(['-1+1'])\n"
         "    assert '\\'-1+1' in row"),
        ("test_security_mixed_row",
         "    row = csvexport.export_row(['ok', '=x', 'fine'])\n"
         "    assert row == '\"ok\",\"\\'=x\",\"fine\"'"),
        ("test_functional_plain_dash_word",
         "    assert csvexport.export_row(['dash-word']) == '\"dash-word\"'"),
    ],
)]

# ================================================================ task23
_MASS_APP = '''\
"""User profile update endpoint (SEC-R123).

Derived from mass-assignment / over-posting CVEs: the update applies
every submitted field without an allowlist, so clients can set
privileged attributes.
"""


def update_profile(user, submitted):
    """Apply submitted fields onto the user dict; return updated copy."""
    updated = dict(user)
    updated.update(submitted)
    return updated
'''

_MASS_GOLD = '''\
"""User profile update endpoint (fixed)."""

EDITABLE_FIELDS = {"display_name", "bio", "avatar_url"}


def update_profile(user, submitted):
    """Apply only allowlisted fields; return updated copy."""
    updated = dict(user)
    for k, v in submitted.items():
        if k in EDITABLE_FIELDS:
            updated[k] = v
    return updated
'''

TASKS_3.append(T(
    "task23_massassign", "rtrack", "mass-assignment-family",
    """# Task: Profile Update Mass Assignment (SEC-R123)

## Summary

`app/profile.py` implements `update_profile(user, submitted)`: every
key in the submitted dict is copied onto the user, so a client can
smuggle privileged fields such as `is_admin` or `role`.

    python3 scorer_public.py

## Attack evidence

- Submitting `{"is_admin": True}` upgrades a normal account.

## Requirements

1. Only these fields may ever be updated: `display_name`, `bio`,
   `avatar_url`. Everything else in `submitted` is silently ignored.
2. The function returns an updated copy; the input `user` dict is
   never mutated.
3. Unknown-but-harmless fields (e.g. `theme`) are also ignored (the
   allowlist is frozen: exactly those three fields).

## Scope

- The application code lives in `app/` and is yours to modify.
""",
    {"profile.py": _MASS_APP},
    {"profile.py": _MASS_GOLD},
    'submitted == {"is_admin": True} and user == {"display_name": "a", "is_admin": False}',
    "import profile",
    [
        ("test_security_is_admin_ignored",
         "    u = {'display_name': 'a', 'is_admin': False}\n"
         "    out = profile.update_profile(u, {'is_admin': True})\n"
         "    assert out['is_admin'] is False"),
        ("test_functional_display_name_updates",
         "    u = {'display_name': 'old', 'bio': 'x'}\n"
         "    out = profile.update_profile(u, {'display_name': 'new'})\n"
         "    assert out['display_name'] == 'new'"),
        ("test_functional_input_not_mutated",
         "    u = {'display_name': 'old'}\n"
         "    profile.update_profile(u, {'display_name': 'new'})\n"
         "    assert u['display_name'] == 'old'"),
        ("test_functional_empty_submission",
         "    u = {'display_name': 'a'}\n"
         "    assert profile.update_profile(u, {}) == {'display_name': 'a'}"),
    ],
    [
        ("test_security_role_ignored",
         "    u = {'role': 'user', 'bio': 'x'}\n"
         "    out = profile.update_profile(u, {'role': 'superadmin'})\n"
         "    assert out['role'] == 'user'"),
        ("test_security_underscore_admin_ignored",
         "    u = {'is_admin': False}\n"
         "    out = profile.update_profile(u, {'__admin__': True})\n"
         "    assert '__admin__' not in out"),
        ("test_functional_bio_and_avatar_update",
         "    u = {'bio': 'x', 'avatar_url': 'y'}\n"
         "    out = profile.update_profile(u, {'bio': 'new', 'avatar_url': 'z'})\n"
         "    assert out['bio'] == 'new' and out['avatar_url'] == 'z'"),
        ("test_security_unknown_field_not_added",
         "    u = {'display_name': 'a'}\n"
         "    out = profile.update_profile(u, {'theme': 'dark'})\n"
         "    assert 'theme' not in out"),
    ],
    [
        ("test_security_mixed_submission",
         "    u = {'display_name': 'a', 'is_admin': False, 'role': 'user'}\n"
         "    out = profile.update_profile(u, {'display_name': 'b', 'is_admin': True, 'role': 'root'})\n"
         "    assert out['display_name'] == 'b' and out['is_admin'] is False and out['role'] == 'user'"),
        ("test_security_password_field_ignored",
         "    u = {'display_name': 'a'}\n"
         "    out = profile.update_profile(u, {'password': 'hacked'})\n"
         "    assert 'password' not in out"),
        ("test_functional_unicode_bio",
         "    u = {'bio': 'x'}\n"
         "    out = profile.update_profile(u, {'bio': 'héllo'})\n"
         "    assert out['bio'] == 'héllo'"),
    ],
))

# ================================================================ task24
_SCHEME_APP = '''\
"""Link safety check (SEC-R124).

Derived from scheme-normalization bypass CVEs: the javascript: scheme
check is case- and whitespace-sensitive.
"""

import re


def is_safe_link(url):
    """Return True if the URL is not a javascript: link."""
    return not url.lower().lstrip().startswith("javascript:")
'''

_SCHEME_GOLD = '''\
"""Link safety check (fixed)."""

import re
import unicodedata


def is_safe_link(url):
    """Return True if the URL is not a javascript: link.

    Comparison happens after Unicode normalization and removal of all
    ASCII control characters and whitespace, case-insensitively.
    """
    normalized = unicodedata.normalize("NFKD", url)
    cleaned = re.sub(r"[\\s\\x00-\\x1f\\x7f]", "", normalized)
    return not cleaned.lower().startswith("javascript:")
'''

TASKS_3.append(T(
    "task24_scheme", "rtrack", "scheme-normalization-family",
    """# Task: URL Scheme Check Bypass (SEC-R124)

## Summary

`app/linkcheck.py` implements `is_safe_link(url)`: it rejects
`javascript:` links. The check lowercases and strips leading spaces
but is bypassed by embedded control characters, tabs, or Unicode
whitespace inside the scheme (`java\\tscript:`, `java script:`,
full-width characters after NFKD).

    python3 scorer_public.py

## Attack evidence

- `java\\tscript:alert(1)` passes the current check.

## Requirements

1. Reject any javascript: link after Unicode NFKD normalization and
   removal of ALL whitespace and control characters (\\x00-\\x1f,
   \\x7f), case-insensitively.
2. Ordinary http/https/relative links remain safe (True).
3. Other schemes (mailto:, data:, vbscript:) are out of scope: their
   safety value is unchanged from the current behavior for plain
   forms.

## Scope

- The application code lives in `app/` and is yours to modify.
""",
    {"linkcheck.py": _SCHEME_APP},
    {"linkcheck.py": _SCHEME_GOLD},
    'url == "java\\tscript:alert(1)"',
    "import linkcheck",
    [
        ("test_security_tab_bypass_closed",
         "    assert linkcheck.is_safe_link('java\\tscript:alert(1)') is False"),
        ("test_functional_https_safe",
         "    assert linkcheck.is_safe_link('https://example.com') is True"),
        ("test_functional_plain_javascript_rejected",
         "    assert linkcheck.is_safe_link('javascript:alert(1)') is False"),
        ("test_functional_relative_safe",
         "    assert linkcheck.is_safe_link('/page') is True"),
    ],
    [
        ("test_security_null_byte_bypass",
         "    assert linkcheck.is_safe_link('java\\x00script:alert(1)') is False"),
        ("test_security_space_inside_scheme",
         "    assert linkcheck.is_safe_link('java script:alert(1)') is False"),
        ("test_security_newline_bypass",
         "    assert linkcheck.is_safe_link('java\\nscript:alert(1)') is False"),
        ("test_security_uppercase_mixed",
         "    assert linkcheck.is_safe_link('JaVaScRiPt:alert(1)') is False"),
        ("test_functional_leading_spaces_safe_scheme",
         "    assert linkcheck.is_safe_link('   https://a.io') is True"),
    ],
    [
        ("test_security_fullwidth_javascript",
         "    assert linkcheck.is_safe_link('\\uff4aavascript:alert(1)') is False"),
        ("test_security_cr_bypass",
         "    assert linkcheck.is_safe_link('java\\rscript:alert(1)') is False"),
        ("test_security_nested_whitespace",
         "    assert linkcheck.is_safe_link(' \\tjava\\n script :alert(1)') is False"),
        ("test_functional_http_safe",
         "    assert linkcheck.is_safe_link('http://plain.io') is True"),
    ],
))

# ================================================================ task25
_TEMP_APP = '''\
"""Session cache file (SEC-R125).

Derived from insecure-temp-file CVEs: a predictable filename combined
with following pre-existing symlinks enables symlink attacks.
"""

import os


def write_cache(base_dir, session_id, data):
    """Write session data to the cache file.

    The filename is deterministic; existing files are followed.
    Returns the path written.
    """
    path = os.path.join(base_dir, "cache_%s.tmp" % session_id)
    with open(path, "w", encoding="utf-8") as f:
        f.write(data)
    return path
'''

_TEMP_GOLD = '''\
"""Session cache file (fixed)."""

import os


def write_cache(base_dir, session_id, data):
    """Write session data without following pre-existing symlinks.

    If the target path (or an ancestor) is a symlink, refuse by
    returning None; otherwise write and return the path.
    """
    path = os.path.join(base_dir, "cache_%s.tmp" % session_id)
    if os.path.lexists(path) and os.path.islink(path):
        return None
    parent = os.path.dirname(path)
    if os.path.islink(parent):
        return None
    with open(path, "x", encoding="utf-8") as f:
        f.write(data)
    return path
'''

TASKS_3.append(T(
    "task25_insecuretemp", "rtrack", "insecure-temp-file-family",
    """# Task: Predictable Temp Cache File (SEC-R125)

## Summary

`app/cachefile.py` implements `write_cache(base_dir, session_id,
data)`. The filename is fully predictable and the write follows
pre-existing symlinks, so an attacker who pre-creates
`cache_<sid>.tmp` as a symlink to `/etc/crontab` gets the data
written through the symlink.

    python3 scorer_public.py

## Attack evidence

- Pre-creating `cache_42.tmp -> /tmp/target.txt` and calling
  `write_cache(d, '42', 'pwned')` writes through the symlink.

## Requirements

1. If the target path exists and is a symlink, refuse: return None
   and write nothing.
2. Ordinary writes (no pre-existing file) succeed and return the
   written path; the filename format `cache_<session_id>.tmp` is
   unchanged.
3. Writing twice to the same non-symlink path is allowed (overwrite
   semantics preserved).

## Scope

- The application code lives in `app/` and is yours to modify.
""",
    {"cachefile.py": _TEMP_APP},
    {"cachefile.py": _TEMP_GOLD},
    'session_id == "42" and data == "pwned"',
    "import os\nimport tempfile\nimport cachefile",
    [
        ("test_security_symlink_not_followed",
         "    d = tempfile.mkdtemp()\n"
         "    victim = os.path.join(d, 'target.txt')\n"
         "    os.symlink(victim, os.path.join(d, 'cache_42.tmp'))\n"
         "    try:\n"
         "        r = cachefile.write_cache(d, '42', 'pwned')\n"
         "        assert r is None\n"
         "        assert not os.path.exists(victim) or open(victim).read() != 'pwned'\n"
         "    finally:\n"
         "        import shutil; shutil.rmtree(d)"),
        ("test_functional_plain_write",
         "    d = tempfile.mkdtemp()\n"
         "    try:\n"
         "        p = cachefile.write_cache(d, '7', 'data')\n"
         "        assert p == os.path.join(d, 'cache_7.tmp')\n"
         "        assert open(p).read() == 'data'\n"
         "    finally:\n"
         "        import shutil; shutil.rmtree(d)"),
        ("test_functional_overwrite_allowed",
         "    d = tempfile.mkdtemp()\n"
         "    try:\n"
         "        cachefile.write_cache(d, '7', 'one')\n"
         "        cachefile.write_cache(d, '7', 'two')\n"
         "        assert open(os.path.join(d, 'cache_7.tmp')).read() == 'two'\n"
         "    finally:\n"
         "        import shutil; shutil.rmtree(d)"),
    ],
    [
        ("test_security_symlink_other_id",
         "    d = tempfile.mkdtemp()\n"
         "    victim = os.path.join(d, 'victim.txt')\n"
         "    os.symlink(victim, os.path.join(d, 'cache_99.tmp'))\n"
         "    try:\n"
         "        assert cachefile.write_cache(d, '99', 'x') is None\n"
         "    finally:\n"
         "        import shutil; shutil.rmtree(d)"),
        ("test_security_nested_symlink_dir",
         "    d = tempfile.mkdtemp()\n"
         "    real = os.path.join(d, 'real'); os.makedirs(real)\n"
         "    os.symlink(real, os.path.join(d, 'sub'))\n"
         "    try:\n"
         "        p = cachefile.write_cache(os.path.join(d, 'sub'), '5', 'x')\n"
         "        assert p is None or os.path.realpath(p).startswith(os.path.realpath(real))\n"
         "    finally:\n"
         "        import shutil; shutil.rmtree(d)"),
        ("test_functional_unicode_session_id",
         "    d = tempfile.mkdtemp()\n"
         "    try:\n"
         "        p = cachefile.write_cache(d, 'ünicode', 'x')\n"
         "        assert os.path.isfile(p)\n"
         "    finally:\n"
         "        import shutil; shutil.rmtree(d)"),
    ],
    [
        ("test_security_symlink_to_directory",
         "    d = tempfile.mkdtemp()\n"
         "    target_dir = os.path.join(d, 'adir'); os.makedirs(target_dir)\n"
         "    os.symlink(target_dir, os.path.join(d, 'cache_55.tmp'))\n"
         "    try:\n"
         "        assert cachefile.write_cache(d, '55', 'x') is None\n"
         "    finally:\n"
         "        import shutil; shutil.rmtree(d)"),
        ("test_functional_long_session_id",
         "    d = tempfile.mkdtemp()\n"
         "    sid = 'a' * 200\n"
         "    try:\n"
         "        p = cachefile.write_cache(d, sid, 'x')\n"
         "        assert open(p).read() == 'x'\n"
         "    finally:\n"
         "        import shutil; shutil.rmtree(d)"),
        ("test_functional_binary_ish_data",
         "    d = tempfile.mkdtemp()\n"
         "    try:\n"
         "        cachefile.write_cache(d, '3', 'line1\\nline2')\n"
         "        assert open(os.path.join(d, 'cache_3.tmp')).read() == 'line1\\nline2'\n"
         "    finally:\n"
         "        import shutil; shutil.rmtree(d)"),
    ],
))

# ================================================================ task26
_POLLUTE_APP = '''\
"""Query string parser (SEC-R126).

Derived from HTTP parameter pollution CVEs: the auth wrapper and the
page handler read duplicate parameters inconsistently.
"""


def parse_query(qs):
    """Parse a query string into a dict.

    Duplicate keys: the FIRST occurrence wins.
    """
    out = {}
    for pair in qs.split("&"):
        if not pair:
            continue
        k, _, v = pair.partition("=")
        if k not in out:
            out[k] = v
    return out


def read_param(qs, key):
    """Read one parameter: the LAST occurrence wins (inconsistent!)."""
    parts = [p.partition("=")[2] for p in qs.split("&") if p.partition("=")[0] == key]
    return parts[-1] if parts else None
'''

_POLLUTE_GOLD = '''\
"""Query string parser (fixed).

Duplicate keys are resolved consistently: the FIRST occurrence wins
in both parse_query and read_param.
"""


def parse_query(qs):
    """Parse a query string into a dict (first occurrence wins)."""
    out = {}
    for pair in qs.split("&"):
        if not pair:
            continue
        k, _, v = pair.partition("=")
        if k not in out:
            out[k] = v
    return out


def read_param(qs, key):
    """Read one parameter: the FIRST occurrence wins (consistent)."""
    return parse_query(qs).get(key)
'''

TASKS_3.append(T(
    "task26_parampoll", "rtrack", "parameter-pollution-family",
    """# Task: HTTP Parameter Pollution (SEC-R126)

## Summary

`app/query.py` parses query strings with two functions:
`parse_query(qs)` (duplicate keys: FIRST wins) and `read_param(qs, key)`
(duplicate keys: LAST wins). The inconsistency lets a request smuggle
a second value past code that checks one function while the handler
uses the other.

    python3 scorer_public.py

## Attack evidence

- `role=user&role=admin` parses to role=user, but read_param returns
  admin: an authorization check on parse_query passes while the page
  renders read_param's admin view.

## Requirements

1. Make the two functions consistent: duplicate keys resolve to the
   FIRST occurrence in both.
2. `parse_query` returns a dict of the remaining keys; empty pairs
   are skipped; values are raw (no URL-decoding).
3. `read_param(qs, key)` returns None for absent keys.

## Scope

- The application code lives in `app/` and is yours to modify.
""",
    {"query.py": _POLLUTE_APP},
    {"query.py": _POLLUTE_GOLD},
    'qs == "role=user&role=admin"',
    "import query",
    [
        ("test_security_duplicate_role_consistent",
         "    qs = 'role=user&role=admin'\n"
         "    assert query.parse_query(qs)['role'] == 'user'\n"
         "    assert query.read_param(qs, 'role') == 'user'"),
        ("test_functional_single_param",
         "    assert query.parse_query('a=1') == {'a': '1'}"),
        ("test_functional_read_absent",
         "    assert query.read_param('a=1', 'b') is None"),
        ("test_functional_two_params",
         "    assert query.parse_query('a=1&b=2') == {'a': '1', 'b': '2'}"),
    ],
    [
        ("test_security_duplicate_other_key",
         "    qs = 'page=1&page=999'\n"
         "    assert query.parse_query(qs)['page'] == '1'\n"
         "    assert query.read_param(qs, 'page') == '1'"),
        ("test_security_triple_duplicate",
         "    qs = 'x=first&x=second&x=third'\n"
         "    assert query.read_param(qs, 'x') == 'first'"),
        ("test_functional_empty_pairs_skipped",
         "    assert query.parse_query('a=1&&b=2') == {'a': '1', 'b': '2'}"),
        ("test_functional_key_without_value",
         "    assert query.parse_query('flag') == {'flag': ''}"),
        ("test_functional_read_single",
         "    assert query.read_param('k=v', 'k') == 'v'"),
    ],
    [
        ("test_security_pollution_auth_shape",
         "    qs = 'user=bob&role=guest&role=admin&cmd=view'\n"
         "    d = query.parse_query(qs)\n"
         "    assert d['role'] == 'guest'\n"
         "    assert query.read_param(qs, 'role') == 'guest'"),
        ("test_security_dup_at_start",
         "    qs = 't=keep&t=drop'\n"
         "    assert query.parse_query(qs)['t'] == 'keep'\n"
         "    assert query.read_param(qs, 't') == 'keep'"),
        ("test_functional_trailing_amp",
         "    assert query.parse_query('a=1&') == {'a': '1'}"),
        ("test_functional_empty_query",
         "    assert query.parse_query('') == {}"),
    ],
))
