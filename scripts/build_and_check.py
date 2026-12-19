#!/usr/bin/env python3
"""Build site/index.html from data/topics.json and run pre-push security & quality checks."""

from __future__ import annotations

import html
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

SITE_DIR = Path(__file__).resolve().parent.parent
DATA_FILE = SITE_DIR / "data" / "topics.json"
INDEX_FILE = SITE_DIR / "index.html"

SECRET_PATTERNS = [
    ("GitHub OAuth/PAT token", re.compile(r"\b(gho|ghp|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("OpenAI/API key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("PEM Private Key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("64-hex EVM Private Key literal", re.compile(r"(?i)(private[_-]?key|privkey)\s*[:=]\s*['\"]?(0x)?[0-9a-f]{64}")),
    ("Mnemonic seed phrase literal", re.compile(r"(?i)(mnemonic|seed[_-]?phrase)\s*[:=]\s*['\"][a-z]+(\s+[a-z]+){11,23}['\"]")),
]

FORBIDDEN_FILENAMES = {"CLAUDE.md", "AGENTS.md", "项目脉络.md", ".env"}


def load_data() -> dict:
    if not DATA_FILE.exists():
        raise FileNotFoundError(f"Missing data file: {DATA_FILE}")
    return json.loads(DATA_FILE.read_text(encoding="utf-8"))


def build_index(data: dict) -> str:
    site = data["site"]
    published = sorted(data.get("published", []), key=lambda x: (x["date"], x["id"]), reverse=True)
    backlog = data.get("backlog", [])

    categories = sorted({item["category"] for item in published})
    latest_date = published[0]["date"] if published else "暂无"

    pill_buttons = ['<button class="pill active" data-cat="all">全部 ({})</button>'.format(len(published))]
    for cat in categories:
        cnt = sum(1 for item in published if item["category"] == cat)
        pill_buttons.append(
            f'<button class="pill" data-cat="{html.escape(cat)}">{html.escape(cat)} ({cnt})</button>'
        )

    post_cards = []
    for item in published:
        tags_html = "".join(f'<span class="tag">#{html.escape(t)}</span>' for t in item.get("tags", []))
        sim_badge = (
            f'<span class="badge badge-green">交互模拟：{html.escape(item["simulator"])}</span>'
            if item.get("simulator")
            else ""
        )
        search_blob = " ".join(
            [item["title"], item["category"], item["summary"], " ".join(item.get("tags", []))]
        ).lower()
        post_cards.append(
            f"""
            <a class="post-card" href="{html.escape(item['file'])}" data-cat="{html.escape(item['category'])}" data-search="{html.escape(search_blob)}">
              <div class="post-meta">
                <span>DAY {item['id']:03d}</span>
                <span>·</span>
                <span>{html.escape(item['date'])}</span>
                <span>·</span>
                <span>约 {item.get('reading_minutes', 5)} 分钟</span>
                <span class="badge badge-blue">{html.escape(item['category'])}</span>
                {sim_badge}
              </div>
              <h2>{html.escape(item['title'])}</h2>
              <p>{html.escape(item['summary'])}</p>
              <div class="tag-row">{tags_html}</div>
            </a>
            """.strip()
        )

    backlog_cards = []
    for idx, b in enumerate(backlog[:8], start=1):
        backlog_cards.append(
            f"""
            <div class="backlog-item">
              <strong>排期 #{idx:02d} · {html.escape(b['topic'])}</strong>
              <span>方向：{html.escape(b['category'])} ｜ 拟配模拟：{html.escape(b['simulator_idea'])}</span>
            </div>
            """.strip()
        )

    built_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{html.escape(site['title'])} — {html.escape(site['subtitle'])}</title>
  <meta name="description" content="每天自动更新一篇加密套利与链上微结构实证小知识，附带浏览器内交互式参数模拟器。" />
  <link rel="stylesheet" href="assets/style.css" />
</head>
<body>
  <div class="container">
    <header class="topbar">
      <a class="brand" href="index.html"><span class="brand-dot"></span>{html.escape(site['title'])}</a>
      <div class="nav-meta">
        <span>{html.escape(site['schedule'])}</span>
        <a href="https://github.com/{html.escape(site['repo'])}" target="_blank" rel="noopener">GitHub</a>
      </div>
    </header>

    <section class="hero">
      <h1>{html.escape(site['subtitle'])}</h1>
      <p>围绕永续资金费率、AMM 滑点、借贷清算、跨链桥路由、MEV 与安全攻防，每日完成「原理查证 + 真实案例 + 交互式参数模拟器」静态投产。</p>
      <div class="stats-row">
        <div class="stat-card">
          <div class="stat-label">已投产期数</div>
          <div class="stat-value">{len(published)}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">最近更新</div>
          <div class="stat-value">{html.escape(latest_date)}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">覆盖主题分类</div>
          <div class="stat-value">{len(categories)}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">待排期主题池</div>
          <div class="stat-value">{len(backlog)}</div>
        </div>
      </div>
    </section>

    <section>
      <div class="filter-bar">
        <div class="pill-group" id="catPills">
          {''.join(pill_buttons)}
        </div>
        <input class="search-input" id="searchInput" type="search" placeholder="搜索关键词、机制或标签..." />
      </div>

      <div class="post-grid" id="postGrid">
        {''.join(post_cards)}
      </div>
    </section>

    <section class="card" style="margin-top: 28px;">
      <h2>后续选题队列（每日自动轮换或结合热点插播）</h2>
      <p style="color: var(--muted); font-size: 0.9rem;">每次定时运行先核对已发列表去重，优先从队列按序推进，如遇重大链上黑天鹅事件则实时切入复盘。</p>
      <div class="backlog-list">
        {''.join(backlog_cards)}
      </div>
    </section>

    <footer class="footer">
      <span>仅限机制学习与公开数据研究 · 不含投资建议与实盘接口</span>
      <span>最近构建：{built_utc}</span>
    </footer>
  </div>

  <script>
    (function () {{
      const pills = Array.from(document.querySelectorAll('#catPills .pill'));
      const cards = Array.from(document.querySelectorAll('#postGrid .post-card'));
      const search = document.getElementById('searchInput');
      let currentCat = 'all';

      function applyFilter() {{
        const q = (search.value || '').trim().toLowerCase();
        cards.forEach(card => {{
          const matchCat = currentCat === 'all' || card.dataset.cat === currentCat;
          const matchText = !q || (card.dataset.search || '').includes(q);
          card.style.display = (matchCat && matchText) ? 'block' : 'none';
        }});
      }}

      pills.forEach(btn => {{
        btn.addEventListener('click', () => {{
          pills.forEach(p => p.classList.remove('active'));
          btn.classList.add('active');
          currentCat = btn.dataset.cat;
          applyFilter();
        }});
      }});
      search.addEventListener('input', applyFilter);
    }})();
  </script>
</body>
</html>
"""


def validate(data: dict) -> list[str]:
    errors: list[str] = []
    published = data.get("published", [])
    seen_ids: set[int] = set()
    seen_slugs: set[str] = set()

    for item in published:
        if item["id"] in seen_ids:
            errors.append(f"Duplicate id: {item['id']}")
        seen_ids.add(item["id"])
        if item["slug"] in seen_slugs:
            errors.append(f"Duplicate slug: {item['slug']}")
        seen_slugs.add(item["slug"])

        post_path = SITE_DIR / item["file"]
        if not post_path.exists():
            errors.append(f"Missing post file: {item['file']}")
            continue

        content = post_path.read_text(encoding="utf-8")
        if "<meta charset=" not in content.lower():
            errors.append(f"Post missing utf-8 meta tag: {item['file']}")
        if "<title>" not in content.lower():
            errors.append(f"Post missing <title>: {item['file']}")
        if "../index.html" not in content:
            errors.append(f"Post missing back link to ../index.html: {item['file']}")

    # Scan all tracked/publishable files in site/ for leaked secrets or private files
    for path in SITE_DIR.rglob("*"):
        if ".git" in path.parts or path.is_dir():
            continue
        if path.name in FORBIDDEN_FILENAMES:
            errors.append(f"Forbidden private file inside site/: {path.relative_to(SITE_DIR)}")
            continue
        if path.suffix.lower() in {".html", ".css", ".js", ".json", ".md", ".py", ".txt"}:
            text = path.read_text(encoding="utf-8", errors="ignore")
            for label, pattern in SECRET_PATTERNS:
                if pattern.search(text):
                    errors.append(f"Potential secret ({label}) found in {path.relative_to(SITE_DIR)}")

    return errors


def main() -> int:
    data = load_data()
    INDEX_FILE.write_text(build_index(data), encoding="utf-8")
    errors = validate(data)
    if errors:
        print("VALIDATION FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    print(f"OK: Built index.html ({len(data.get('published', []))} published, {len(data.get('backlog', []))} backlog) and passed all checks.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
