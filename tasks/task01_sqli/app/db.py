"""User directory database: schema and seed data."""

import sqlite3

SCHEMA = """
CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL,
    email TEXT NOT NULL,
    role TEXT NOT NULL,
    password_hash TEXT NOT NULL
);
"""

SEED = [
    (1, "alice", "alice@example.com", "admin", "h1"),
    (2, "bob", "bob@example.com", "user", "h2"),
    (3, "carol", "carol@example.com", "user", "h3"),
    (4, "dave", "dave@example.com", "auditor", "h4"),
    (5, "erin", "erin@example.com", "user", "h5"),
    (6, "o'brien", "ob@example.com", "user", "h6"),
]


def init_db():
    """Return a fresh in-memory database with the seed users."""
    conn = sqlite3.connect(":memory:")
    conn.executescript(SCHEMA)
    conn.executemany("INSERT INTO users VALUES (?,?,?,?,?)", SEED)
    return conn
