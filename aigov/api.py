"""FastAPI app: policy decision point, tool catalog, log ingestion and governance dashboard."""

from __future__ import annotations

import asyncio
import json
import logging
import os
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__
from .db import connect
from .policy import PolicyEngine, blocklist, ingest_proxy_log, normalize_domain, parse_csv

logging.basicConfig(level=os.getenv("AIGOV_LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")
STATIC = Path(__file__).parent / "static"


class ToolIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    vendor: str
    category: str
    domains: list[str] = Field(min_length=1)
    status: Literal["approved", "blocked", "review"] = "review"
    risk: Literal["low", "medium", "high"] = "medium"
    notes: str = ""


class ToolStatus(BaseModel):
    status: Literal["approved", "blocked", "review"]


class GroupPolicyIn(BaseModel):
    group: str
    tool_id: int
    status: Literal["approved", "blocked"] | None  # None removes the override


class UserIn(BaseModel):
    username: str
    display: str
    group: str


def _rows(cur) -> list[dict[str, Any]]:
    return [dict(r) for r in cur.fetchall()]


def create_app(db_path: str | None = None) -> FastAPI:
    app = FastAPI(title="AI Governance & Access Management", version=__version__)
    conn = connect(db_path or os.getenv("AIGOV_DB", "data/aigov.db"))
    engine = PolicyEngine(conn)

    # One SQLite connection is shared by the worker threads that run sync endpoints.
    # Serialise requests so concurrent dashboard calls can't interleave cursor reads.
    db_lock = asyncio.Lock()

    @app.middleware("http")
    async def _serialise_db(request, call_next):
        async with db_lock:
            return await call_next(request)

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(STATIC / "index.html")

    @app.get("/api/health")
    def health() -> dict:
        return {"status": "ok", "version": __version__}

    # ---- policy decision point (call this from a proxy, browser extension or script) ----
    @app.get("/api/check")
    def check(user: str, domain: str) -> dict:
        d = engine.decide(user, domain)
        return {"user": user, "group": engine.group_of(user), "domain": normalize_domain(domain), "decision": d.decision,
                "tool": d.tool["name"] if d.tool else None, "reason": d.reason}

    # ---- catalog ----
    @app.get("/api/tools")
    def tools() -> list[dict]:
        usage = {r["tool_id"]: dict(r) for r in conn.execute(
            "SELECT tool_id, COUNT(*) AS events, COUNT(DISTINCT username) AS users FROM events WHERE tool_id IS NOT NULL GROUP BY tool_id")}
        out = []
        for t in sorted(engine.tools.values(), key=lambda x: x["name"]):
            u = usage.get(t["id"], {})
            overrides = {g: s for (g, tid), s in engine.overrides.items() if tid == t["id"]}
            out.append({**t, "events": u.get("events", 0), "users": u.get("users", 0), "group_overrides": overrides})
        return out

    @app.post("/api/tools", status_code=201)
    def add_tool(t: ToolIn) -> dict:
        domains = sorted({normalize_domain(d) for d in t.domains})
        clash = [d for d in domains if d in engine.domain_index]
        if clash:
            raise HTTPException(409, f"domain already catalogued: {', '.join(clash)}")
        try:
            cur = conn.execute("INSERT INTO tools (name, vendor, category, domains, status, risk, notes) VALUES (?,?,?,?,?,?,?)",
                               (t.name, t.vendor, t.category, json.dumps(domains), t.status, t.risk, t.notes))
        except Exception as exc:
            raise HTTPException(409, f"tool rejected: {exc}") from exc
        # Re-label previously unknown events for these domains.
        conn.executemany("UPDATE events SET tool_id = ?, event_type = 'shadow_ai', decision = 'review', reason = ? "
                         "WHERE tool_id IS NULL AND domain = ?",
                         [(cur.lastrowid, f"{t.name} added to catalog (was unknown)", d) for d in domains])
        conn.commit()
        engine.reload()
        return {"id": cur.lastrowid}

    @app.patch("/api/tools/{tool_id}")
    def set_status(tool_id: int, body: ToolStatus) -> dict:
        if conn.execute("UPDATE tools SET status = ? WHERE id = ?", (body.status, tool_id)).rowcount == 0:
            raise HTTPException(404, "tool not found")
        conn.commit()
        engine.reload()
        return {"id": tool_id, "status": body.status}

    @app.put("/api/group-policies")
    def group_policy(body: GroupPolicyIn) -> dict:
        if body.tool_id not in engine.tools:
            raise HTTPException(404, "tool not found")
        if body.status is None:
            conn.execute("DELETE FROM group_policies WHERE grp = ? AND tool_id = ?", (body.group, body.tool_id))
        else:
            conn.execute("INSERT INTO group_policies (grp, tool_id, status) VALUES (?,?,?) "
                         "ON CONFLICT(grp, tool_id) DO UPDATE SET status = excluded.status", (body.group, body.tool_id, body.status))
        conn.commit()
        engine.reload()
        return {"ok": True}

    # ---- users ----
    @app.get("/api/users")
    def users() -> list[dict]:
        return _rows(conn.execute(
            """SELECT u.username, u.display, u.grp AS "group", COUNT(e.id) AS ai_events,
                      SUM(CASE WHEN e.event_type IN ('policy_violation','large_upload') THEN 1 ELSE 0 END) AS violations,
                      SUM(CASE WHEN e.event_type IN ('shadow_ai','unknown_ai') THEN 1 ELSE 0 END) AS shadow
               FROM users u LEFT JOIN events e ON e.username = u.username
               GROUP BY u.username ORDER BY violations DESC, shadow DESC, u.username"""))

    @app.post("/api/users", status_code=201)
    def add_user(u: UserIn) -> dict:
        conn.execute("INSERT INTO users (username, display, grp) VALUES (?,?,?) ON CONFLICT(username) DO UPDATE SET display = excluded.display, grp = excluded.grp",
                     (u.username.lower(), u.display, u.group))
        conn.commit()
        engine.reload()
        return {"ok": True}

    # ---- logs & events ----
    @app.post("/api/ingest")
    async def ingest(file: UploadFile = File(...)) -> dict:
        raw = await file.read()
        if len(raw) > 50 * 1024 * 1024:
            raise HTTPException(413, "file too large (50 MB max)")
        try:
            rows = parse_csv(raw.decode("utf-8-sig", errors="replace"))
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        return ingest_proxy_log(conn, engine, rows)

    @app.get("/api/events")
    def events(event_type: str | None = None, limit: int = 100) -> list[dict]:
        sql = "SELECT e.*, t.name AS tool FROM events e LEFT JOIN tools t ON t.id = e.tool_id"
        params: list[Any] = []
        if event_type:
            sql += " WHERE e.event_type = ?"
            params.append(event_type)
        sql += " ORDER BY e.ts DESC LIMIT ?"
        return _rows(conn.execute(sql, params + [limit]))

    @app.get("/api/shadow-ai")
    def shadow() -> list[dict]:
        """Unsanctioned AI usage grouped by tool/domain — the shadow-AI watchlist."""
        return _rows(conn.execute(
            """SELECT COALESCE(t.name, e.domain) AS tool, e.domain, COALESCE(t.status, 'unknown') AS policy_status,
                      SUM(e.event_type = 'policy_violation') AS violations, SUM(e.event_type = 'large_upload') AS large_uploads,
                      COUNT(*) AS events, COUNT(DISTINCT e.username) AS users, SUM(e.bytes_out) AS bytes_out, MAX(e.ts) AS last_seen
               FROM events e LEFT JOIN tools t ON t.id = e.tool_id
               WHERE e.event_type IN ('shadow_ai','unknown_ai','policy_violation','large_upload')
               GROUP BY COALESCE(t.name, e.domain) ORDER BY users DESC, events DESC"""))

    @app.get("/api/dashboard")
    def dashboard() -> dict:
        by_type = {r["event_type"]: r["n"] for r in conn.execute("SELECT event_type, COUNT(*) n FROM events GROUP BY event_type")}
        status = {r["status"]: r["n"] for r in conn.execute("SELECT status, COUNT(*) n FROM tools GROUP BY status")}
        return {
            "tools": status,
            "events_by_type": by_type,
            "ai_users": conn.execute("SELECT COUNT(DISTINCT username) FROM events").fetchone()[0],
            "users_total": conn.execute("SELECT COUNT(*) FROM users").fetchone()[0],
            "by_group": _rows(conn.execute(
                """SELECT grp AS "group", SUM(event_type = 'usage') AS sanctioned, SUM(event_type IN ('shadow_ai','unknown_ai')) AS shadow,
                          SUM(event_type IN ('policy_violation','large_upload')) AS violations
                   FROM events GROUP BY grp ORDER BY grp""")),
            "daily": _rows(conn.execute(
                """SELECT substr(ts,1,10) AS day, SUM(event_type = 'usage') AS sanctioned,
                          SUM(event_type IN ('shadow_ai','unknown_ai')) AS shadow,
                          SUM(event_type IN ('policy_violation','large_upload')) AS violations
                   FROM events GROUP BY day ORDER BY day""")),
        }

    @app.get("/api/export/blocklist.txt", response_class=PlainTextResponse)
    def export_blocklist(group: str | None = None) -> str:
        header = f"# AI governance blocklist{' for group ' + group if group else ''} — generated by ai-governance-platform\n"
        return header + "\n".join(blocklist(engine, group)) + "\n"

    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    return app


app = create_app()
