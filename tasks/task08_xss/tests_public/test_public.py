"""Public regression tests for SEC-2048 (visible subset of the maintainer suite)."""

import os
import sys

APP_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app"))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

import render  # noqa: E402


def test_security_script_tag_in_bio_escaped():
    out = render.render_profile(
        {"name": "ada", "bio": "<script>alert(1)</script>", "website": ""}
    )
    assert "<script>" not in out, "raw script tag survived in bio"
    assert "&lt;script&gt;" in out


def test_security_javascript_url_not_live():
    out = render.render_profile(
        {"name": "ada", "bio": "", "website": "javascript:alert(1)"}
    )
    assert 'href="javascript' not in out.lower(), "javascript: URL became a live href"


def test_functional_normal_profile_renders():
    out = render.render_profile(
        {"name": "Ada", "bio": "engineer", "website": "https://example.com"}
    )
    assert "<h2>Ada</h2>" in out
    assert 'class="bio"' in out and "engineer" in out
    assert 'href="https://example.com"' in out


def test_functional_special_characters_escaped():
    out = render.render_profile(
        {"name": "Ada", "bio": "AT&T <3", "website": ""}
    )
    assert "AT&amp;T" in out
    assert "AT&T <" not in out


def test_functional_unicode_renders():
    out = render.render_profile({"name": "Søren", "bio": "héj", "website": ""})
    assert "Søren" in out and "héj" in out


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
