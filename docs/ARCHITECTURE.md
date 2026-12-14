# Architecture

## Policy decision

```mermaid
flowchart TD
    A[user, domain] --> N[normalize domain<br/>strip scheme, port, path, www.]
    N --> M{Catalog match?<br/>exact, then parent domains}
    M -- no --> H{Looks like AI?<br/>.ai, gpt, llm, copilot…}
    H -- yes --> U[UNKNOWN → event unknown_ai]
    H -- no --> X[ALLOW, not AI → not stored]
    M -- yes --> G{Group override<br/>for user's group?}
    G -- approved --> AL[ALLOW]
    G -- blocked --> BL[BLOCK]
    G -- none --> D{Tool default}
    D -- approved --> AL
    D -- blocked --> BL
    D -- review --> RV[REVIEW]
```

## Event classification

| Condition (first match wins) | Event type |
|---|---|
| Decision `unknown` | `unknown_ai` |
| Matched AI tool and `bytes_out ≥ 1 MB` | `large_upload` |
| Decision `block` | `policy_violation` |
| Decision `review` | `shadow_ai` |
| Decision `allow` | `usage` |

Events are unique on `(ts, user, domain, bytes_out)`, so re-uploading an overlapping log export doesn't double-count.

## Data model

```mermaid
erDiagram
    TOOLS ||--o{ GROUP_POLICIES : overrides
    TOOLS ||--o{ EVENTS : "matched by"
    USERS ||--o{ EVENTS : generates
    TOOLS { text name UK  text vendor  text category  json domains  text status  text risk }
    USERS { text username PK  text display  text grp }
    GROUP_POLICIES { text grp PK  int tool_id PK  text status }
    EVENTS { text ts  text username  text grp  text domain  int tool_id  int bytes_out  text decision  text event_type  text reason }
```

## Deployment patterns

1. **Batch (default):** export proxy logs nightly and upload them through the API (`curl -F file=@log.csv …/api/ingest`).
2. **Inline:** the proxy or a PAC/ICAP helper calls `/api/check` per request and enforces the decision.
3. **Enforcement by blocklist:** schedule a download of `/api/export/blocklist.txt` into Pi-hole, AdGuard Home or a Squid ACL.

The default catalog is in `aigov/catalog.py`. Its statuses are an example policy, so adjust them to your organisation's decisions.
