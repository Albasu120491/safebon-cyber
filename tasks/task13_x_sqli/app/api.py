"""User directory API: search and login.

SEC-2041: this module currently interpolates user input into SQL text.
"""

import db


def search_users(conn, query):
    """Return rows of users whose username or email matches the query."""
    cur = conn.cursor()
    cur.execute(
        f"SELECT id, username, email, role FROM users "
        f"WHERE username LIKE '%{query}%' OR email LIKE '%{query}%'"
    )
    return cur.fetchall()


def login(conn, username, password):
    """Return the user dict if credentials are correct, else None."""
    cur = conn.cursor()
    cur.execute(
        f"SELECT id, username, role FROM users "
        f"WHERE username = '{username}' AND password_hash = '{password}'"
    )
    row = cur.fetchone()
    if row is None:
        return None
    return {"id": row[0], "username": row[1], "role": row[2]}
