import io
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aigov.api import create_app  # noqa: E402
from aigov.db import connect  # noqa: E402
from aigov.policy import PolicyEngine, blocklist, classify, ingest_proxy_log, normalize_domain, parse_csv  # noqa: E402
from aigov.seed import seed  # noqa: E402


@pytest.fixture
def engine():
    conn = connect(":memory:")
    conn.execute("INSERT INTO users VALUES ('eng1', 'Eng', 'Engineering'), ('fin1', 'Fin', 'Finance')")
    tid = conn.execute("SELECT id FROM tools WHERE name = 'GitHub Copilot'").fetchone()[0]
    conn.execute("INSERT INTO group_policies VALUES ('Engineering', ?, 'approved')", (tid,))
    conn.commit()
    return PolicyEngine(conn)


@pytest.mark.parametrize("raw,expected", [
    ("https://www.ChatGPT.com/c/123", "chatgpt.com"), ("claude.ai:443", "claude.ai"), ("  poe.com ", "poe.com")])
def test_normalize_domain(raw, expected):
    assert normalize_domain(raw) == expected


def test_subdomain_matches_parent(engine):
    assert engine.match_tool("api.chatgpt.com")["name"] == "ChatGPT"
    assert engine.match_tool("notchatgpt.com") is None


def test_group_override_beats_default(engine):
    assert engine.decide("eng1", "api.githubcopilot.com").decision == "allow"
    assert engine.decide("fin1", "api.githubcopilot.com").decision == "block"


def test_default_statuses(engine):
    assert engine.decide("fin1", "copilot.microsoft.com").decision == "allow"
    assert engine.decide("fin1", "chat.deepseek.com").decision == "block"
    assert engine.decide("fin1", "claude.ai").decision == "review"
    assert engine.decide("fin1", "outlook.office.com").decision == "allow"
    assert engine.decide("fin1", "llm-notes-demo.ai").decision == "unknown"


def test_classification(engine):
    assert classify(engine.decide("fin1", "chat.deepseek.com"), 500) == "policy_violation"
    assert classify(engine.decide("fin1", "claude.ai"), 500) == "shadow_ai"
    assert classify(engine.decide("fin1", "copilot.microsoft.com"), 5_000_000) == "large_upload"


def test_ingest_drops_non_ai_and_dedupes(engine):
    rows = [
        {"timestamp": "2026-12-01T10:00:00", "user": "fin1", "domain": "chatgpt.com", "bytes_out": "100"},
        {"timestamp": "2026-12-01T10:00:00", "user": "fin1", "domain": "chatgpt.com", "bytes_out": "100"},
        {"timestamp": "2026-12-01T10:01:00", "user": "fin1", "domain": "outlook.office.com", "bytes_out": "100"},
        {"timestamp": "", "user": "fin1", "domain": "x"},
    ]
    s = ingest_proxy_log(engine.conn, engine, rows)
    assert s == {"read": 4, "ai_events": 1, "ignored_non_ai": 1, "invalid": 1, "duplicates": 1}


def test_parse_csv_requires_columns():
    with pytest.raises(ValueError):
        parse_csv("time,who\n1,2\n")


def test_blocklist_respects_group(engine):
    assert "api.githubcopilot.com" in blocklist(engine)
    assert "api.githubcopilot.com" not in blocklist(engine, "Engineering")


def test_seeded_sample_data():
    conn = connect(":memory:")
    stats = seed(conn)
    assert stats["ai_events"] > 500 and stats["invalid"] == 0
    types = {r[0] for r in conn.execute("SELECT DISTINCT event_type FROM events")}
    assert {"usage", "shadow_ai", "policy_violation", "unknown_ai"} <= types


def test_api_flow():
    c = TestClient(create_app(":memory:"))
    c.post("/api/users", json={"username": "Demo.A", "display": "A", "group": "Sales"})
    assert c.get("/api/check", params={"user": "demo.a", "domain": "poe.com"}).json()["decision"] == "block"
    csv = "timestamp,user,domain,bytes_out\n2026-12-01T09:00:00,demo.a,new-gpt-tool.ai,10\n"
    r = c.post("/api/ingest", files={"file": ("log.csv", io.BytesIO(csv.encode()), "text/csv")})
    assert r.json()["ai_events"] == 1
    assert c.get("/api/shadow-ai").json()[0]["policy_status"] == "unknown"
    # Cataloguing the unknown tool relabels its past events.
    r = c.post("/api/tools", json={"name": "New GPT Tool", "vendor": "X", "category": "Chatbot", "domains": ["new-gpt-tool.ai"]})
    assert r.status_code == 201
    assert c.get("/api/events").json()[0]["tool"] == "New GPT Tool"
    assert c.post("/api/tools", json={"name": "Dup", "vendor": "X", "category": "C", "domains": ["poe.com"]}).status_code == 409
    tid = r.json()["id"]
    assert c.patch(f"/api/tools/{tid}", json={"status": "blocked"}).status_code == 200
    assert "new-gpt-tool.ai" in c.get("/api/export/blocklist.txt").text
    assert c.post("/api/ingest", files={"file": ("bad.csv", io.BytesIO(b"a,b\n1,2\n"), "text/csv")}).status_code == 422
