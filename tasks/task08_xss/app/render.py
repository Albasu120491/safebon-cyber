"""Profile HTML fragment renderer.

SEC-2048: user-controlled fields are interpolated into the template
without escaping, allowing markup and script injection.
"""


def render_profile(profile):
    """Render a user profile dict to an HTML fragment."""
    name = profile.get("name", "")
    bio = profile.get("bio", "")
    website = profile.get("website", "")
    return (
        '<div class="profile">'
        f"<h2>{name}</h2>"
        f'<p class="bio">{bio}</p>'
        f'<a href="{website}">{website}</a>'
        "</div>"
    )
