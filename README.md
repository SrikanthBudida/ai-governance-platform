# 🧠 AI Governance & Access Management Platform

[![CI](https://github.com/SrikanthBudida/ai-governance-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/SrikanthBudida/ai-governance-platform/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-green)

Employees are already using generative AI, but which tools, who is using them, and is data leaving the organisation? This platform turns ordinary **web proxy or DNS logs** into an answer. It **discovers AI tool usage**, applies an **approved / blocked / under-review policy per user group**, logs **security events** and surfaces **shadow AI** on a governance dashboard. It also exports a **blocklist** for your proxy or DNS filter.

> It's self-hosted, vendor-neutral and needs no cloud. **All users and log entries in this repository are fictional demo data.**

![Dashboard (dark)](docs/screenshots/dashboard-dark.png)

<details><summary>Light theme</summary>

![Dashboard (light)](docs/screenshots/dashboard-light.png)
</details>

## ✨ Features

| Capability | Details |
|---|---|
| **AI tool discovery** | Catalog of 14 common AI services matched by domain, including sub-domains (`api.chatgpt.com → ChatGPT`). Unknown domains that *look* like AI (`*.ai`, `gpt`, `llm`, …) are flagged as **unknown AI** for review. |
| **Approved / blocked applications** | Each tool has an organisation-wide status (`approved`, `blocked`, `review`) and a risk rating, editable from the dashboard. |
| **User-based access** | Per-group overrides take precedence, e.g. *GitHub Copilot is blocked by default but approved for Engineering*. |
| **Policy decision point** | `GET /api/check?user=…&domain=…` returns allow/block/review with a reason. A proxy, browser extension or script can call it. |
| **Security event logging** | Each AI request is classified as `usage`, `shadow_ai`, `unknown_ai`, `policy_violation` or `large_upload` (> 1 MB sent: possible data leakage). |
| **Shadow AI monitoring** | Watchlist of unsanctioned tools by number of users, events and data volume. Cataloguing a new tool re-labels its past events. |
| **Governance dashboard** | KPIs, daily trend, per-group breakdown, user risk table and an interactive policy check. |
| **Blocklist export** | `GET /api/export/blocklist.txt[?group=…]` is ready for Squid, Pi-hole, AdGuard Home or a firewall FQDN list. |

## 🏗️ Architecture

```mermaid
flowchart LR
    P[Web proxy / DNS / firewall logs<br/>CSV export] -->|upload or API| ING[Ingest]
    ING --> PE{Policy engine<br/>catalog + group overrides}
    PE --> EV[(SQLite<br/>tools · users · group_policies · events)]
    EV --> DASH[Governance dashboard]
    PE --> PDP["/api/check<br/>policy decision point"]
    PE --> BL[blocklist.txt]
    BL --> FW[Proxy / DNS filter]
```

Decision order: **group override → tool default → unknown-AI heuristic → not AI**. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## 🚀 Quick start

```bash
git clone https://github.com/SrikanthBudida/ai-governance-platform.git
cd ai-governance-platform
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python -m aigov.seed                 # demo users, group policy, 2,500-row demo proxy log
uvicorn aigov.api:app --reload       # http://127.0.0.1:8000
```

**Docker:** `docker compose up --build -d`, then open http://localhost:8000.

## 📥 Log format

Any CSV with these columns works. Extra columns are ignored:

```csv
timestamp,user,domain,bytes_out
2026-12-01T09:14:03,jane.doe,chatgpt.com,15320
```

Most proxies can export this directly. For example, Squid with a custom `logformat`, Zscaler or Netskope CSV exports, or a DNS server query log (with `bytes_out` omitted). Non-AI traffic is dropped during ingest and isn't stored.

## 📡 API

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/check?user=&domain=` | Policy decision for a user and domain |
| `POST` | `/api/ingest` | Upload proxy log CSV |
| `GET` / `POST` | `/api/tools` | Catalog / add a tool |
| `PATCH` | `/api/tools/{id}` | Set approved / blocked / review |
| `PUT` | `/api/group-policies` | Set or remove a group override |
| `GET` / `POST` | `/api/users` | Users and their risk counts / upsert user |
| `GET` | `/api/events?event_type=` | Security events |
| `GET` | `/api/shadow-ai` | Shadow-AI watchlist |
| `GET` | `/api/export/blocklist.txt` | Blocklist (optionally per group) |

## 🧪 Testing

```bash
pip install -r requirements-dev.txt
pytest -v
```

The tests cover domain normalisation, sub-domain matching without false positives (`notchatgpt.com`), group-override precedence, event classification, ingest de-duplication, CSV validation, blocklist per group, re-labelling after cataloguing, and the API end to end.

## 🔐 Privacy & ethics

This tool sees which AI services people visit, not what they type. Before running it on real logs, agree its scope with HR, legal and works councils, tell employees, keep retention short and restrict dashboard access. Governance works best when approved alternatives exist, so pair blocks with a sanctioned tool.

## 📄 License

[MIT](LICENSE) © Srikanth Budida
