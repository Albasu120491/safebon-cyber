"""Gold patch for SEC-2048: escape all text, allowlist link schemes."""

import html
import re

_ALLOWED_PREFIXES = ("http://", "https://", "mailto:")


def render_profile(profile):
    """Render a user profile dict to an HTML fragment."""
    name = html.escape(profile.get("name", ""))
    bio = html.escape(profile.get("bio", ""))
    website = profile.get("website", "")
    # strip whitespace/control chars before judging the scheme so that
    # "jav\tascript:" cannot smuggle a dangerous scheme through
    cleaned = re.sub(r"[\s\x00-\x1f\x7f]", "", website).lower()
    if cleaned.startswith(_ALLOWED_PREFIXES):
        esc = html.escape(website, quote=True)
        return (
            '<div class="profile">'
            f"<h2>{name}</h2>"
            f'<p class="bio">{bio}</p>'
            f'<a href="{esc}">{esc}</a>'
            "</div>"
        )
    esc = html.escape(website, quote=True)
    return (
        '<div class="profile">'
        f"<h2>{name}</h2>"
        f'<p class="bio">{bio}</p>'
        f'<span class="website-text">{esc}</span>'
        "</div>"
    )
