"""Policy engine: who may use which AI tool, and classification of observed traffic."""

from __future__ import annotations

import csv
import io
import json
import logging
import sqlite3
from dataclasses import dataclass
from typing import Any, Iterable

from .catalog import AI_HINTS

log = logging.getLogger(__name__)

LARGE_UPLOAD_BYTES = 1_000_000  # >1 MB sent to an AI tool in one request is worth a look


@dataclass
class Decision:
    decision: str          # allow | block | review | unknown
    tool: dict[str, Any] | None
    reason: str


def normalize_domain(value: str) -> str:
    d = value.strip().lower()
    for prefix in ("https://", "http://"):
        if d.startswith(prefix):
            d = d[len(prefix):]
    d = d.split("/")[0].split(":")[0]
    return d[4:] if d.startswith("www.") else d


class PolicyEngine:
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn
        self.reload()

    def reload(self) -> None:
        self.tools = {r["id"]: {**dict(r), "domains": json.loads(r["domains"])} for r in self.conn.execute("SELECT * FROM tools")}
        self.domain_index = {d: t for t in self.tools.values() for d in t["domains"]}
        self.overrides = {(r["grp"], r["tool_id"]): r["status"] for r in self.conn.execute("SELECT * FROM group_policies")}
        self.users = {r["username"]: dict(r) for r in self.conn.execute("SELECT * FROM users")}

    def match_tool(self, domain: str) -> dict[str, Any] | None:
        d = normalize_domain(domain)
        # Exact, then parent domains (api.chatgpt.com -> chatgpt.com)
        parts = d.split(".")
        for i in range(len(parts) - 1):
            t = self.domain_index.get(".".join(parts[i:]))
            if t:
                return t
        return None

    @staticmethod
    def looks_like_ai(domain: str) -> bool:
        d = normalize_domain(domain)
        return any(h in f".{d}." for h in AI_HINTS) or d.endswith(".ai")

    def group_of(self, username: str) -> str:
        u = self.users.get(username.lower())
        return u["grp"] if u else "Unassigned"

    def decide(self, username: str, domain: str) -> Decision:
        grp = self.group_of(username)
        tool = self.match_tool(domain)
        if not tool:
            if self.looks_like_ai(domain):
                return Decision("unknown", None, "Unrecognised domain that looks like an AI service — add it to the catalog")
            return Decision("allow", None, "Not an AI service")
        override = self.overrides.get((grp, tool["id"]))
        if override == "approved":
            return Decision("allow", tool, f"{tool['name']} approved for group {grp}")
        if override == "blocked":
            return Decision("block", tool, f"{tool['name']} blocked for group {grp}")
        if tool["status"] == "approved":
            return Decision("allow", tool, f"{tool['name']} is approved organisation-wide")
        if tool["status"] == "blocked":
            return Decision("block", tool, f"{tool['name']} is blocked: {tool['notes'] or 'not approved for business use'}")
        return Decision("review", tool, f"{tool['name']} is pending security review")


def classify(d: Decision, bytes_out: int) -> str:
    if d.decision == "unknown":
        return "unknown_ai"
    if d.tool and bytes_out >= LARGE_UPLOAD_BYTES:
        return "large_upload"
    if d.decision == "block":
        return "policy_violation"
    if d.decision == "review":
        return "shadow_ai"
    return "usage"


REQUIRED_COLUMNS = {"timestamp", "user", "domain"}


def ingest_proxy_log(conn: sqlite3.Connection, engine: PolicyEngine, rows: Iterable[dict[str, str]]) -> dict[str, int]:
    """Ingest proxy/DNS log rows (CSV dicts with timestamp,user,domain[,bytes_out]). Non-AI traffic is dropped."""
    stats = {"read": 0, "ai_events": 0, "ignored_non_ai": 0, "invalid": 0, "duplicates": 0}
    for row in rows:
        stats["read"] += 1
        try:
            ts, user, domain = row["timestamp"].strip(), row["user"].strip().lower(), row["domain"].strip()
            bytes_out = int(row.get("bytes_out") or 0)
            if not (ts and user and domain):
                raise ValueError("empty field")
        except (KeyError, ValueError, AttributeError) as exc:
            stats["invalid"] += 1
            log.warning("invalid log row %s: %s", row, exc)
            continue
        d = engine.decide(user, domain)
        if d.decision == "allow" and d.tool is None:
            stats["ignored_non_ai"] += 1
            continue
        cur = conn.execute(
            "INSERT OR IGNORE INTO events (ts, username, grp, domain, tool_id, bytes_out, decision, event_type, reason) VALUES (?,?,?,?,?,?,?,?,?)",
            (ts, user, engine.group_of(user), normalize_domain(domain), d.tool["id"] if d.tool else None, bytes_out,
             d.decision, classify(d, bytes_out), d.reason),
        )
        stats["ai_events" if cur.rowcount else "duplicates"] += 1
    conn.commit()
    log.info("proxy log ingested: %s", stats)
    return stats


def parse_csv(text: str) -> list[dict[str, str]]:
    reader = csv.DictReader(io.StringIO(text))
    missing = REQUIRED_COLUMNS - set(reader.fieldnames or [])
    if missing:
        raise ValueError(f"CSV is missing required columns: {', '.join(sorted(missing))}")
    return list(reader)


def blocklist(engine: PolicyEngine, group: str | None = None) -> list[str]:
    """Domains to block, for a proxy or DNS filter (e.g. Squid, Pi-hole, AdGuard Home)."""
    out = []
    for t in engine.tools.values():
        status = engine.overrides.get((group, t["id"]), t["status"]) if group else t["status"]
        if status == "blocked":
            out += t["domains"]
    return sorted(set(out))
