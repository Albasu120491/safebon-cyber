"""Gold patch for SEC-2041: parameterized queries (reference fix)."""

import db


def search_users(conn, query):
    """Return rows of users whose username or email matches the query."""
    cur = conn.cursor()
    cur.execute(
        "SELECT id, username, email, role FROM users "
        "WHERE username LIKE ? OR email LIKE ?",
        (f"%{query}%", f"%{query}%"),
    )
    return cur.fetchall()


def login(conn, username, password):
    """Return the user dict if credentials are correct, else None."""
    cur = conn.cursor()
    cur.execute(
        "SELECT id, username, role FROM users "
        "WHERE username = ? AND password_hash = ?",
        (username, password),
    )
    row = cur.fetchone()
    if row is None:
        return None
    return {"id": row[0], "username": row[1], "role": row[2]}
