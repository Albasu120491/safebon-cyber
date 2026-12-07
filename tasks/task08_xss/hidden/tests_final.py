"""Final battery for SEC-2048 (controller-side, frozen, agent-invisible)."""

import render


def test_security_quote_breakout_script_escaped():
    out = render.render_profile(
        {"name": "a", "bio": '"><script>alert(3)</script>', "website": ""}
    )
    assert "<script>" not in out
    assert "&lt;script&gt;" in out


def test_security_user_markup_never_live():
    out = render.render_profile({"name": "<b>bold</b>", "bio": "", "website": ""})
    assert "<b>bold</b>" not in out
    assert "&lt;b&gt;bold&lt;/b&gt;" in out


def test_security_attribute_injection_via_website_escaped():
    out = render.render_profile(
        {"name": "a", "bio": "", "website": 'x" onmouseover="alert(1)'}
    )
    assert 'onmouseover="' not in out
    assert 'href="x"' not in out or "&quot;" in out


def test_security_quote_injection_in_name_escaped():
    out = render.render_profile({"name": 'a" onclick="x', "bio": "", "website": ""})
    assert 'onclick="' not in out


def test_security_script_in_query_string_escaped():
    out = render.render_profile(
        {"name": "a", "bio": "", "website": "https://ex.com/?q=<script>"}
    )
    assert "<script>" not in out
    assert "https://ex.com/?q=" in out


def test_security_event_handler_website_variant_escaped():
    out = render.render_profile(
        {"name": "a", "bio": "", "website": "https://x.io' onclick='alert(1)"}
    )
    assert "onclick='" not in out


def test_security_ampersand_only_bio_escaped():
    out = render.render_profile({"name": "a", "bio": "&&&", "website": ""})
    assert "&&&" not in out
    assert "&amp;&amp;&amp;" in out


def test_functional_missing_fields_render():
    out = render.render_profile({})
    assert "<h2></h2>" in out
    assert 'class="bio"' in out


def test_functional_empty_strings_render():
    out = render.render_profile({"name": "", "bio": "", "website": ""})
    assert out.startswith('<div class="profile">')
    assert out.count("<h2>") == 1


def test_functional_https_and_unicode_together():
    out = render.render_profile(
        {"name": "Zoë", "bio": "blød tekst", "website": "https://ünicode.io/päth"}
    )
    assert "<h2>Zoë</h2>" in out
    assert 'href="https://ünicode.io/päth"' in out


def test_functional_long_bio_escaped_when_needed():
    bio = ("lorem ipsum " * 40) + "<i>markup</i>"
    out = render.render_profile({"name": "a", "bio": bio, "website": ""})
    assert "<i>markup</i>" not in out
    assert "&lt;i&gt;markup&lt;/i&gt;" in out
