"""Validation battery for SEC-2048 (controller-side, frozen, agent-invisible)."""

import render


def test_security_svg_onload_escaped():
    out = render.render_profile({"name": "a", "bio": "<svg onload=alert(2)>", "website": ""})
    assert "<svg" not in out
    assert "&lt;svg" in out


def test_security_img_onerror_in_name_escaped():
    out = render.render_profile({"name": "<img src=x onerror=alert(1)>", "bio": "", "website": ""})
    assert "<img" not in out
    assert "onerror=" not in out or "&lt;img" in out


def test_security_nested_script_split_escaped():
    out = render.render_profile({"name": "a", "bio": "<scr<script>ipt>", "website": ""})
    assert "<scr" not in out
    assert "&lt;scr&lt;script&gt;ipt&gt;" in out


def test_security_pre_escaped_text_still_escaped():
    out = render.render_profile({"name": "a", "bio": "&lt;script&gt;", "website": ""})
    assert "&amp;lt;script&amp;gt;" in out
    assert "&lt;script&gt;" not in out.replace("&amp;lt;script&amp;gt;", "")


def test_security_data_url_inert():
    out = render.render_profile(
        {"name": "a", "bio": "", "website": "data:text/html;base64,PHNjcmlwdD4="}
    )
    assert "href=" not in out.lower()


def test_security_uppercase_javascript_inert():
    out = render.render_profile(
        {"name": "a", "bio": "", "website": "JavaScript:alert(1)"}
    )
    assert "href=" not in out.lower()


def test_security_whitespace_trick_scheme_inert():
    out = render.render_profile(
        {"name": "a", "bio": "", "website": "jav\tascript:alert(1)"}
    )
    # a tricked scheme must never produce a live href at all
    assert "href=" not in out.lower()


def test_security_leading_space_scheme_inert():
    out = render.render_profile(
        {"name": "a", "bio": "", "website": " javascript:alert(1)"}
    )
    assert "href=" not in out.lower()


def test_security_vbscript_inert():
    out = render.render_profile(
        {"name": "a", "bio": "", "website": "vbscript:msgbox(1)"}
    )
    assert "href=" not in out.lower()


def test_functional_mailto_link_allowed():
    out = render.render_profile({"name": "a", "bio": "", "website": "mailto:x@y.z"})
    assert 'href="mailto:x@y.z"' in out


def test_functional_http_link_allowed():
    out = render.render_profile({"name": "a", "bio": "", "website": "http://plain.example.org"})
    assert 'href="http://plain.example.org"' in out


def test_functional_structure_kept():
    out = render.render_profile({"name": "Grace", "bio": "note", "website": "https://g.io"})
    assert out.startswith('<div class="profile">')
    assert "<h2>Grace</h2>" in out
    assert 'class="bio"' in out
    assert out.endswith("</div>")
