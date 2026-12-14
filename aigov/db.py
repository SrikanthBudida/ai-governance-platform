"""SQLite schema."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from .catalog import DEFAULT_TOOLS

SCHEMA = """
CREATE TABLE IF NOT EXISTS tools (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    name      TEXT NOT NULL UNIQUE,
    vendor    TEXT NOT NULL,
    category  TEXT NOT NULL,
    domains   TEXT NOT NULL,                      -- JSON array
    status    TEXT NOT NULL CHECK (status IN ('approved','blocked','review')),
    risk      TEXT NOT NULL CHECK (risk IN ('low','medium','high')),
    notes     TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS users (
    username  TEXT PRIMARY KEY,
    display   TEXT NOT NULL,
    grp       TEXT NOT NULL
);

-- Per-group override of a tool's default status.
CREATE TABLE IF NOT EXISTS group_policies (
    grp     TEXT NOT NULL,
    tool_id INTEGER NOT NULL REFERENCES tools(id) ON DELETE CASCADE,
    status  TEXT NOT NULL CHECK (status IN ('approved','blocked')),
    PRIMARY KEY (grp, tool_id)
);

CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         TEXT NOT NULL,
    username   TEXT NOT NULL,
    grp        TEXT NOT NULL,
    domain     TEXT NOT NULL,
    tool_id    INTEGER REFERENCES tools(id),
    bytes_out  INTEGER NOT NULL DEFAULT 0,
    decision   TEXT NOT NULL,       -- allow | block | review | unknown
    event_type TEXT NOT NULL,       -- usage | policy_violation | shadow_ai | unknown_ai | large_upload
    reason     TEXT NOT NULL,
    UNIQUE (ts, username, domain, bytes_out)
);
CREATE INDEX IF NOT EXISTS ix_events_type ON events(event_type, ts);
CREATE INDEX IF NOT EXISTS ix_events_user ON events(username);
"""


def connect(path: str, seed_catalog: bool = True) -> sqlite3.Connection:
    if path != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)
    if seed_catalog and not conn.execute("SELECT 1 FROM tools LIMIT 1").fetchone():
        conn.executemany(
            "INSERT INTO tools (name, vendor, category, domains, status, risk, notes) VALUES (?,?,?,?,?,?,?)",
            [(n, v, c, json.dumps(d), s, r, notes) for n, v, c, d, s, r, notes in DEFAULT_TOOLS],
        )
        conn.commit()
    return conn
