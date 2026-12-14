"""Load demo users/group policy and ingest the sample proxy log.

    python -m aigov.seed            # uses data/aigov.db
    python -m aigov.seed --reset
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path

from .db import connect
from .policy import PolicyEngine, ingest_proxy_log, parse_csv

GROUPS = {"Engineering": 8, "Finance": 5, "Sales": 6, "HR": 3, "IT Security": 3}
SAMPLE = Path(__file__).resolve().parents[1] / "sample_data" / "proxy_log.csv"


def demo_users() -> list[tuple[str, str, str]]:
    users = []
    n = 1
    for grp, count in GROUPS.items():
        for _ in range(count):
            users.append((f"demo.user{n:02d}", f"Demo User {n:02d}", grp))
            n += 1
    return users


def seed(conn, log_path: Path = SAMPLE) -> dict:
    conn.executemany("INSERT OR IGNORE INTO users (username, display, grp) VALUES (?,?,?)", demo_users())
    tid = conn.execute("SELECT id FROM tools WHERE name = 'GitHub Copilot'").fetchone()["id"]
    conn.execute("INSERT OR IGNORE INTO group_policies (grp, tool_id, status) VALUES ('Engineering', ?, 'approved')", (tid,))
    gid = conn.execute("SELECT id FROM tools WHERE name = 'Hugging Face'").fetchone()["id"]
    conn.execute("INSERT OR IGNORE INTO group_policies (grp, tool_id, status) VALUES ('Finance', ?, 'blocked')", (gid,))
    conn.commit()
    engine = PolicyEngine(conn)
    return ingest_proxy_log(conn, engine, parse_csv(log_path.read_text(encoding="utf-8")))


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--db", default=os.getenv("AIGOV_DB", "data/aigov.db"))
    p.add_argument("--reset", action="store_true")
    a = p.parse_args()
    if a.reset and os.path.exists(a.db):
        os.remove(a.db)
    conn = connect(a.db)
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
        print("already seeded — use --reset")
        return
    print("seeded:", seed(conn))


if __name__ == "__main__":
    main()
