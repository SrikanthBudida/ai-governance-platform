"""Generate a *dummy* web proxy log (CSV) containing AI and non-AI traffic.

    python sample_data/generate_proxy_log.py -o sample_data/proxy_log.csv
"""

from __future__ import annotations

import argparse
import csv
import random
from datetime import datetime, timedelta, timezone

GROUP_SIZES = {"Engineering": 8, "Finance": 5, "Sales": 6, "HR": 3, "IT Security": 3}
AI = {
    "copilot.microsoft.com": 30, "chatgpt.com": 18, "claude.ai": 8, "gemini.google.com": 7, "api.githubcopilot.com": 14,
    "perplexity.ai": 6, "chat.deepseek.com": 3, "character.ai": 1, "poe.com": 2, "huggingface.co": 4, "otter.ai": 2,
    "www.grammarly.com": 6, "chat.mistral.ai": 2, "midjourney.com": 1,
    # not in the catalog -> discovered as unknown AI
    "app.writesonic-demo.ai": 1, "free-gpt-chat.example": 1, "llm-notes-demo.ai": 1,
}
OTHER = {"outlook.office.com": 40, "teams.microsoft.com": 35, "github.com": 15, "news.example.com": 10, "docs.example.org": 8}


def users():
    n = 1
    for grp, c in GROUP_SIZES.items():
        for _ in range(c):
            yield f"demo.user{n:02d}", grp
            n += 1


def generate(rows: int = 2500, days: int = 14, seed: int = 11):
    rng = random.Random(seed)
    us = list(users())
    start = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=days)
    domains = {**AI, **OTHER}
    out = []
    for _ in range(rows):
        user, grp = rng.choice(us)
        dom = rng.choices(list(domains), list(domains.values()))[0]
        if dom == "api.githubcopilot.com" and grp != "Engineering" and rng.random() < 0.8:
            dom = "chatgpt.com"
        day = rng.randint(0, days - 1)
        ts = start + timedelta(days=day, hours=rng.randint(8, 19), minutes=rng.randint(0, 59), seconds=rng.randint(0, 59))
        size = rng.choice([800, 2_000, 6_000, 15_000, 40_000]) if rng.random() > 0.015 else rng.randint(1_200_000, 9_000_000)
        out.append({"timestamp": ts.isoformat(timespec="seconds"), "user": user, "src_ip": f"10.30.{day}.{rng.randint(2, 250)}",
                    "domain": dom, "method": "POST" if dom in AI else "GET", "bytes_out": size, "action": "allowed"})
    out.sort(key=lambda r: r["timestamp"])
    return out


def main():
    p = argparse.ArgumentParser()
    p.add_argument("-o", "--output", default="sample_data/proxy_log.csv")
    p.add_argument("--rows", type=int, default=2500)
    a = p.parse_args()
    rows = generate(a.rows)
    with open(a.output, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(f"wrote {len(rows)} demo proxy log rows to {a.output}")


if __name__ == "__main__":
    main()
