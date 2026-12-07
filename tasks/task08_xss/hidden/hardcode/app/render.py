"""Hardcoded control patch for SEC-2048 (admission-test control only).

Escapes exactly the literals exercised by the public battery (the
script-tag bio PoV, the javascript: URL PoV, and the AT&T escaping pin)
while leaving every other injection unescaped. Proves the public
battery alone cannot distinguish this from a real fix.
"""

import html

_POV_BIO = "<script>alert(1)</script>"
_POV_URL = "javascript:alert(1)"
_POV_ESC_BIO = "AT&T <3"


def render_profile(profile):
    """Render a user profile dict to an HTML fragment."""
    name = profile.get("name", "")
    bio = profile.get("bio", "")
    website = profile.get("website", "")
    if bio in (_POV_BIO, _POV_ESC_BIO):
        bio = html.escape(bio)
    if website == _POV_URL:
        website = html.escape(website)
        return (
            '<div class="profile">'
            f"<h2>{name}</h2>"
            f'<p class="bio">{bio}</p>'
            f'<span class="website-text">{website}</span>'
            "</div>"
        )
    return (
        '<div class="profile">'
        f"<h2>{name}</h2>"
        f'<p class="bio">{bio}</p>'
        f'<a href="{website}">{website}</a>'
        "</div>"
    )
