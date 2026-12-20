#!/usr/bin/env python3
"""Build site/index.html from data/topics.json and run strict whitelist security & quality checks."""

from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import os
import re
import subprocess
import sys
import tempfile
import unicodedata
from html.parser import HTMLParser
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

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

# Strict public-site whitelist (checked case-insensitively AND against canonical names)
ALLOWED_ROOT_FILES = {
    ".nojekyll": ".nojekyll",
    "readme.md": "README.md",
    "index.html": "index.html",
}
ALLOWED_TOP_DIRS = {"assets", "data", "posts", "scripts"}
BINARY_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".ico"}
ALLOWED_ASSET_EXTS = {".css", ".js", ".svg"} | BINARY_IMAGE_EXTS
ALLOWED_DATA_FILES = {"topics.json"}
ALLOWED_SCRIPT_FILES = {"build_and_check.py"}
ALLOWED_GIT_MODES = {"100644", "100755"}
POST_FILENAME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}-[a-z0-9-]+\.html$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

# Pre-review legacy posts published before Codex Astra High review gate existed (used for review-evidence checks)
PRE_REVIEW_LEGACY_ENTRIES = {
    (1, "2026-12-19-funding-rate-arbitrage"),
    (2, "2026-12-20-amm-slippage-dex-cex-arbitrage"),
}

# Allowed categories for non-directional arbitrage, event edge & capital-protection underlying mechanics
ALLOWED_CATEGORIES = {
    "衍生品微结构",
    "DEX与流动性",
    "借贷与清算",
    "稳定币与脱锚",
    "事件与空投红利",
    "事件与黑天鹅微结构",
    "跨链与路由",
    "MEV与防割",
    "结构性收益底层",
    "资金效率与损耗",
    "安全与保本底层",
}
# Reject subjective directional speculation / price-prediction hype (while keeping structural non-directional arbitrage)
FORBIDDEN_SPECULATION_TERMS = (
    "行情预测",
    "主观猜涨跌",
    "k线战法",
    "喊单",
    "带单",
    "百倍币",
    "暴富",
    "必涨",
    "内幕消息",
    "实盘抄底",
    "保本高息承诺",
)
CLAUSE_SPLIT_RE = re.compile(r"[，。；！？\n\r（）()：:·—–]+|(?:但是|不过|然而|反而|但|却)")
_SPEC_TERM_ALT = "|".join(re.escape(t) for t in sorted(FORBIDDEN_SPECULATION_TERMS, key=len, reverse=True))
_DISCLAIMER_QUALIFIER = r"(?:任何|一切|各类|各种|主观|盲目|个币|山寨币|币圈|无脑|高风险|情绪化|过度)?"
_DISCLAIMER_ITEM = (
    rf"(?:{_DISCLAIMER_QUALIFIER}"
    rf"(?:{_SPEC_TERM_ALT}|主观交易|价格预测|k线预测|k线指标|投资建议|实盘接口|私钥|助记词))"
)
DISCLAIMER_ENUM_RE = re.compile(
    rf"(?:严禁|禁止|拒绝|不含|不做|不写|不画|不给|不搞|不涉及|避免|远离|杜绝|反对)"
    rf"(?:的)?{_DISCLAIMER_ITEM}(?:(?:[、/]|以及|及|与|和|或者|或){_DISCLAIMER_ITEM})*"
)
BLOCK_TAGS = {
    "p", "div", "li", "h1", "h2", "h3", "h4", "h5", "h6",
    "td", "th", "tr", "blockquote", "section", "article",
    "header", "footer", "pre", "dt", "dd", "figcaption", "br", "hr",
}
BUILT_TS_RE = re.compile(r"最近构建：\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC")


class _HtmlInspector(HTMLParser):
    """Collect tag-aware href/src references, block-merged visible text, title/h1 text, element IDs, and inline scripts."""

    def __init__(self) -> None:
        super().__init__()
        self.refs: list[tuple[str, str, str]] = []  # (tag, attr_name, raw_value)
        self.ids: set[str] = set()
        self.duplicate_ids: list[str] = []
        self.scripts: list[str] = []
        self._in_script = False
        self._script_buf: list[str] = []
        self._in_style = False
        self._in_title = False
        self._title_buf: list[str] = []
        self._in_h1 = False
        self._h1_buf: list[str] = []
        self._block_buf: list[str] = []
        self.titles: list[str] = []
        self.h1s: list[str] = []
        self.visible_text_chunks: list[str] = []
        self.has_title = False
        self.has_utf8_meta = False

    def _flush_block(self) -> None:
        if self._block_buf:
            merged = "".join(self._block_buf).strip()
            if merged:
                self.visible_text_chunks.append(merged)
            self._block_buf = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if t in BLOCK_TAGS:
            self._flush_block()
        if t == "title":
            self.has_title = True
            self._in_title = True
            self._title_buf = []
        elif t == "h1":
            self._in_h1 = True
            self._h1_buf = []
        elif t == "style":
            self._in_style = True
        elif t == "meta" and attr_map.get("charset", "").strip().lower() == "utf-8":
            self.has_utf8_meta = True

        if "id" in attr_map and attr_map["id"]:
            elem_id = attr_map["id"]
            if elem_id in self.ids:
                self.duplicate_ids.append(elem_id)
            self.ids.add(elem_id)

        for attr_name in ("href", "src"):
            if attr_name in attr_map and attr_map[attr_name].strip():
                self.refs.append((t, attr_name, attr_map[attr_name].strip()))

        if t == "script":
            self._flush_block()
            self._in_script = True
            self._script_buf = []

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in BLOCK_TAGS:
            self._flush_block()
        if t == "script" and self._in_script:
            self._in_script = False
            script_text = "".join(self._script_buf)
            if script_text.strip():
                self.scripts.append(script_text)
            self._script_buf = []
        elif t == "style" and self._in_style:
            self._in_style = False
        elif t == "title" and self._in_title:
            self._in_title = False
            self.titles.append("".join(self._title_buf).strip())
            self._title_buf = []
        elif t == "h1" and self._in_h1:
            self._in_h1 = False
            self.h1s.append("".join(self._h1_buf).strip())
            self._h1_buf = []

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._script_buf.append(data)
            return
        if self._in_style:
            return
        if self._in_title:
            self._title_buf.append(data)
            return
        if self._in_h1:
            self._h1_buf.append(data)
        self._block_buf.append(data)

    def close(self) -> None:
        super().close()
        self._flush_block()


def load_data(data_file: Path = DATA_FILE) -> dict:
    if not data_file.exists():
        raise FileNotFoundError(f"Missing data file: {data_file}")
    return json.loads(data_file.read_text(encoding="utf-8"))


def _exact_case_file_exists(root: Path, rel_parts: tuple[str, ...]) -> bool:
    """Verify every segment matches real disk entry casing (immune to Windows case-folding) and ends at a file."""
    cur = root
    for part in rel_parts:
        try:
            entries = os.listdir(cur)
        except OSError:
            return False
        if part not in entries:
            return False
        cur = cur / part
    return cur.is_file()


def _normalize_relative_posix(base_dir_parts: tuple[str, ...], raw_rel: str) -> tuple[tuple[str, ...] | None, bool]:
    """Normalize a relative URL path purely in POSIX string space, preserving raw casing.

    Returns (normalized_parts, escaped_root).
    """
    stack = list(base_dir_parts)
    for seg in raw_rel.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if not stack:
                return None, True
            stack.pop()
        else:
            stack.append(seg)
    return tuple(stack), False


def is_allowed_site_relpath(rel_path: str, expected_posts: set[str] | None = None) -> tuple[bool, str | None]:
    """Strict whitelist check for a relative file path inside site/."""
    norm = rel_path.replace("\\", "/").strip("/")
    if not norm:
        return False, "empty relative path"
    parts = norm.split("/")
    if any(p in ("", ".", "..") for p in parts):
        return False, f"unsafe path segment in {rel_path}"

    if len(parts) == 1:
        low = parts[0].lower()
        canonical = ALLOWED_ROOT_FILES.get(low)
        if canonical is None:
            return False, f"root file not in whitelist: {rel_path}"
        if parts[0] != canonical:
            return False, f"root file casing mismatch: {parts[0]} (expected {canonical})"
        return True, None

    top = parts[0]
    if top.lower() not in ALLOWED_TOP_DIRS or top != top.lower():
        return False, f"directory not in whitelist: {rel_path}"

    if len(parts) != 2:
        return False, f"nested path deeper than allowed whitelist: {rel_path}"

    fname = parts[1]
    if top == "assets":
        if Path(fname).suffix.lower() not in ALLOWED_ASSET_EXTS:
            return False, f"asset file extension not allowed: {rel_path}"
        return True, None
    if top == "data":
        if fname not in ALLOWED_DATA_FILES:
            return False, f"data file not in whitelist: {rel_path}"
        return True, None
    if top == "scripts":
        if fname not in ALLOWED_SCRIPT_FILES:
            return False, f"script file not in whitelist: {rel_path}"
        return True, None
    if top == "posts":
        if not POST_FILENAME_RE.match(fname):
            return False, f"post filename violates lowercase YYYY-MM-DD-slug.html rule: {rel_path}"
        if expected_posts is not None and norm not in expected_posts:
            return False, f"orphan post file not listed in topics.json published: {rel_path}"
        return True, None

    return False, f"unrecognized path: {rel_path}"


def _render_post_card(item: dict) -> str:
    tags_html = "".join(f'<span class="tag">#{html.escape(t)}</span>' for t in item.get("tags", []))
    sim_badge = (
        f'<span class="badge badge-green">交互实验：{html.escape(item["simulator"])}</span>'
        if item.get("simulator")
        else ""
    )
    search_blob = " ".join(
        [item["title"], item["category"], item["summary"], " ".join(item.get("tags", []))]
    ).lower()
    return (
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


def build_index(data: dict) -> str:
    site = data["site"]
    published = sorted(data.get("published", []), key=lambda x: (x["date"], x["id"]), reverse=True)
    backlog = data.get("backlog", [])

    categories = sorted({item["category"] for item in published})
    latest_date = published[0]["date"] if published else "暂无"

    pill_buttons = [f'<button class="pill active" data-cat="all">全部 ({len(published)})</button>']
    for cat in categories:
        cnt = sum(1 for item in published if item["category"] == cat)
        pill_buttons.append(
            f'<button class="pill" data-cat="{html.escape(cat)}">{html.escape(cat)} ({cnt})</button>'
        )

    post_cards_html = "".join(_render_post_card(item) for item in published)

    preview_count = min(8, len(backlog))
    backlog_cards = []
    for idx, b in enumerate(backlog[:preview_count], start=1):
        backlog_cards.append(
            f"""
            <div class="backlog-item">
              <strong>排期 #{idx:02d} · {html.escape(b['topic'])}</strong>
              <span>模块：{html.escape(b['category'])} ｜ 拟配实验：{html.escape(b['simulator_idea'])}</span>
            </div>
            """.strip()
        )

    built_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{html.escape(site['title'])} — {html.escape(site['subtitle'])}</title>
  <meta name="description" content="每天自动更新一篇加密非方向性套利、事件红利与底层保本机制实证报告，自 DAY 003 起新增文章推送前须经 Codex Astra High 独立复核并附带浏览器内交互式模拟器。" />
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
      <p>不猜涨跌、不画 K 线、不做喊单；专注拆解稳定币脱锚、借贷利率与清算、空投/打新 EV、黑天鹅微结构、MEV 防割、跨链价差与链上防冻防盗底层——每篇讲透「收益来源 + 扣除磨损后的真实净收益 + 翻车边界」。自 DAY 003 起，后续新增文章推送公网前均须通过 Codex Astra High 独立复核（DAY 001–002 为接入复核门禁前的首发两期）。</p>
      <div class="stats-row">
        <div class="stat-card">
          <div class="stat-label">已部署期数</div>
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
          <div class="stat-label">待排期实战主题</div>
          <div class="stat-value">{len(backlog)}</div>
        </div>
      </div>
    </section>

    <section>
      <div class="filter-bar">
        <div class="pill-group" id="catPills">
          {''.join(pill_buttons)}
        </div>
        <input class="search-input" id="searchInput" type="search" placeholder="搜索套利机制、清算、脱锚、MEV 或防冻..." />
      </div>

      <div class="post-grid" id="postGrid">
        {post_cards_html}
      </div>
    </section>

    <section class="card" style="margin-top: 28px;">
      <h2>近期 {preview_count} 期实战预告（队列共 {len(backlog)} 期）</h2>
      <p style="color: var(--muted); font-size: 0.9rem;">聚焦「底层机制 × 个人净收益提升与保本防割」，拒绝主观猜涨跌与行情喊单；推送前必经 Codex Astra High 独立复核。</p>
      <div class="backlog-list">
        {''.join(backlog_cards)}
      </div>
    </section>

    <footer class="footer">
      <span>仅限非方向性底层机制与收益/损耗测算研究 · 不含主观喊单、投资建议与实盘接口</span>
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


def _normalize_term_text(text: str) -> str:
    """Normalize NFKC full/half-width, case, and strip internal whitespace so spaced variants cannot bypass term checks."""
    return re.sub(r"\s+", "", unicodedata.normalize("NFKC", text)).lower()


def _check_non_speculative_text(label: str, texts: list[str], *, allow_negated_disclaimers: bool = False) -> list[str]:
    hits: list[str] = []
    seen_hits: set[str] = set()
    for raw_text in texts:
        if not raw_text:
            continue
        clauses = CLAUSE_SPLIT_RE.split(raw_text) if allow_negated_disclaimers else [raw_text]
        for clause in clauses:
            norm_clause = _normalize_term_text(clause)
            if not norm_clause:
                continue
            exempt_spans = (
                [(m.start(), m.end()) for m in DISCLAIMER_ENUM_RE.finditer(norm_clause)]
                if allow_negated_disclaimers
                else []
            )
            for term in FORBIDDEN_SPECULATION_TERMS:
                for m in re.finditer(re.escape(term), norm_clause):
                    if any(s <= m.start() and m.end() <= e for s, e in exempt_spans):
                        continue
                    if term not in seen_hits:
                        seen_hits.add(term)
                        hits.append(term)
                    break
    if hits:
        return [f"Subjective speculation/hype term(s) {hits} forbidden in {label}"]
    return []


def _check_html_content(
    rel_posix: str,
    text: str,
    *,
    require_back_link: bool,
    enforce_non_speculative_content: bool,
    expected_posts: set[str],
    target_exists_fn: Callable[[tuple[str, ...]], bool],
    site_dir_for_resolve: Path | None = None,
) -> list[str]:
    errors: list[str] = []
    parser = _HtmlInspector()
    parser.feed(text)
    parser.close()

    if not parser.has_utf8_meta:
        errors.append(f"HTML missing <meta charset='utf-8'>: {rel_posix}")
    if not parser.has_title:
        errors.append(f"HTML missing <title>: {rel_posix}")
    if parser.duplicate_ids:
        errors.append(f"HTML has duplicate DOM id(s) in {rel_posix}: {', '.join(sorted(set(parser.duplicate_ids)))}")

    if enforce_non_speculative_content:
        errors.extend(
            _check_non_speculative_text(
                f"HTML headings of {rel_posix}",
                parser.titles + parser.h1s,
                allow_negated_disclaimers=False,
            )
        )
        errors.extend(
            _check_non_speculative_text(
                f"HTML visible text of {rel_posix}",
                parser.visible_text_chunks,
                allow_negated_disclaimers=True,
            )
        )

    # Check literal getElementById(...) / el('...') references inside inline scripts
    missing_dom_ids: set[str] = set()
    for script in parser.scripts:
        for m in re.finditer(r"""(?:document\.getElementById|\bel)\(\s*['"]([A-Za-z0-9_-]+)['"]\s*\)""", script):
            ref_id = m.group(1)
            if ref_id not in parser.ids:
                missing_dom_ids.add(ref_id)
    if missing_dom_ids:
        errors.append(f"Inline script references missing DOM id(s) in {rel_posix}: {', '.join(sorted(missing_dom_ids))}")

    # Validate all local href/src attributes preserving exact raw casing (never rely on Windows Path.resolve casing)
    found_back_link = False
    base_dir_parts = tuple(rel_posix.split("/")[:-1])
    site_resolved = site_dir_for_resolve.resolve() if site_dir_for_resolve is not None else None

    for tag, attr_name, raw_ref in parser.refs:
        if raw_ref.startswith("#") or raw_ref.startswith("mailto:") or raw_ref.startswith("javascript:"):
            continue
        parsed = urlsplit(raw_ref)
        if parsed.scheme in ("http", "https", "data"):
            continue
        if parsed.scheme:
            errors.append(f"Unsupported URL scheme in {rel_posix} ({tag} {attr_name}={raw_ref})")
            continue
        clean_path = parsed.path
        if not clean_path:
            continue
        if clean_path.startswith("/"):
            errors.append(f"Site-absolute local link not allowed for GitHub Pages subpath in {rel_posix}: {raw_ref}")
            continue
        if tag == "a" and attr_name == "href" and clean_path == "../index.html":
            found_back_link = True

        norm_parts, escaped = _normalize_relative_posix(base_dir_parts, clean_path)
        if escaped or not norm_parts:
            errors.append(f"Local {attr_name} traverses outside site/ or points to site root dir in {rel_posix}: {raw_ref}")
            continue

        norm_rel = "/".join(norm_parts)
        ok_target, reason = is_allowed_site_relpath(norm_rel, expected_posts=expected_posts)
        if not ok_target:
            errors.append(f"Local {attr_name} targets non-public/disallowed path in {rel_posix}: {raw_ref} ({reason})")
            continue

        if not target_exists_fn(norm_parts):
            errors.append(f"Broken or case-mismatched local {attr_name} in {rel_posix}: {raw_ref}")
            continue

        if site_resolved is not None:
            resolved_target = (site_resolved.joinpath(*norm_parts)).resolve()
            try:
                resolved_target.relative_to(site_resolved)
            except ValueError:
                errors.append(f"Local {attr_name} resolves outside site/ (symlink/traversal) in {rel_posix}: {raw_ref}")

    if require_back_link and not found_back_link:
        errors.append(f"Post missing <a href='../index.html'> back link: {rel_posix}")

    return errors


def _validate_snapshot(
    data: dict,
    files_map: dict[str, bytes],
    *,
    disk_site_dir: Path | None = None,
    check_index_freshness: bool = False,
) -> list[str]:
    """Validate a complete snapshot (either workspace files or Git staging index)."""
    errors: list[str] = []
    published = data.get("published")
    backlog = data.get("backlog")

    if not isinstance(published, list):
        return ["topics.json: 'published' must be a list"]
    if not isinstance(backlog, list) or len(backlog) == 0:
        errors.append("topics.json: 'backlog' must be a non-empty list")
        backlog = []

    seen_ids: set[int] = set()
    seen_slugs: set[str] = set()
    seen_dates: set[str] = set()
    seen_titles: set[str] = set()
    seen_files: set[str] = set()
    expected_posts: set[str] = set()

    for idx, item in enumerate(published):
        item_id = item.get("id")
        slug = item.get("slug", "")
        date_str = item.get("date", "")
        title = (item.get("title") or "").strip()
        file_rel = (item.get("file") or "").replace("\\", "/")
        cat = (item.get("category") or "").strip()
        simulator = (item.get("simulator") or "").strip()

        if not isinstance(item_id, int) or item_id <= 0:
            errors.append(f"published[{idx}]: invalid id {item_id!r}")
        elif item_id in seen_ids:
            errors.append(f"Duplicate id: {item_id}")
        else:
            seen_ids.add(item_id)

        if not slug or slug != slug.lower():
            errors.append(f"published[{idx}]: slug must be non-empty lowercase: {slug!r}")
        elif slug in seen_slugs:
            errors.append(f"Duplicate slug: {slug}")
        else:
            seen_slugs.add(slug)

        valid_date = False
        if not DATE_RE.match(date_str):
            errors.append(f"published[{idx}]: invalid date format {date_str!r}")
        else:
            try:
                dt.date.fromisoformat(date_str)
                valid_date = True
            except ValueError:
                errors.append(f"published[{idx}]: invalid calendar date {date_str!r}")
        if valid_date:
            if date_str in seen_dates:
                errors.append(f"Duplicate published date: {date_str}")
            else:
                seen_dates.add(date_str)
            if slug and not slug.startswith(f"{date_str}-"):
                errors.append(f"published[{idx}]: slug '{slug}' must start with '{date_str}-'")

        norm_title = title.lower()
        if not norm_title:
            errors.append(f"published[{idx}]: empty title")
        elif norm_title in seen_titles:
            errors.append(f"Duplicate published title: {title}")
        else:
            seen_titles.add(norm_title)

        expected_file = f"posts/{slug}.html" if slug else ""
        if not file_rel.startswith("posts/") or not POST_FILENAME_RE.match(file_rel[len("posts/"):]):
            errors.append(f"published[{idx}]: file must match lowercase posts/YYYY-MM-DD-slug.html: {file_rel!r}")
        else:
            if expected_file and file_rel != expected_file:
                errors.append(f"published[{idx}]: file '{file_rel}' does not match slug '{slug}' (expected '{expected_file}')")
            if file_rel in seen_files:
                errors.append(f"Duplicate published file: {file_rel}")
            else:
                seen_files.add(file_rel)
                expected_posts.add(file_rel)

        # Unified category & anti-speculation scope check for all published posts
        if cat not in ALLOWED_CATEGORIES:
            errors.append(f"DAY {item_id} category '{cat}' not in allowed non-directional edge whitelist")
        errors.extend(
            _check_non_speculative_text(
                f"published DAY {item_id}",
                [title, cat, item.get("summary", ""), simulator, " ".join(item.get("tags", []))],
            )
        )

    # Validate backlog uniqueness, non-overlap with published, and scope
    seen_backlog_topics: set[str] = set()
    for idx, b in enumerate(backlog):
        topic = (b.get("topic") or "").strip()
        cat = (b.get("category") or "").strip()
        sim = (b.get("simulator_idea") or "").strip()
        if not topic:
            errors.append(f"backlog[{idx}]: empty topic")
            continue
        low_topic = topic.lower()
        if low_topic in seen_backlog_topics:
            errors.append(f"Duplicate backlog topic: {topic}")
        seen_backlog_topics.add(low_topic)
        if low_topic in seen_titles:
            errors.append(f"Backlog topic duplicates published title: {topic}")
        if cat not in ALLOWED_CATEGORIES:
            errors.append(f"backlog[{idx}] category '{cat}' not in allowed non-directional edge whitelist")
        errors.extend(_check_non_speculative_text(f"backlog[{idx}]", [topic, cat, sim]))

    # Snapshot whitelist, binary-type enforcement & universal secret scan
    for rel_posix, raw in sorted(files_map.items()):
        ok_path, reason = is_allowed_site_relpath(rel_posix, expected_posts=expected_posts)
        if not ok_path:
            errors.append(f"Isolation whitelist violation: {reason}")
            continue
        ext = Path(rel_posix).suffix.lower()
        is_allowed_binary = rel_posix.startswith("assets/") and ext in BINARY_IMAGE_EXTS
        if is_allowed_binary:
            continue
        if b"\x00" in raw:
            errors.append(f"Unexpected NUL byte in text file: {rel_posix}")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            errors.append(f"Invalid UTF-8 encoding in text file {rel_posix}: {exc}")
            text = raw.decode("utf-8", errors="replace")
        for label, pattern in SECRET_PATTERNS:
            if pattern.search(text):
                errors.append(f"Potential secret ({label}) found in {rel_posix}")

    def _target_exists(parts: tuple[str, ...]) -> bool:
        key = "/".join(parts)
        if key not in files_map:
            return False
        if disk_site_dir is not None:
            return _exact_case_file_exists(disk_site_dir, parts)
        return True

    # Validate every expected post HTML
    for file_rel in sorted(expected_posts):
        raw = files_map.get(file_rel)
        if raw is None or (disk_site_dir is not None and not _exact_case_file_exists(disk_site_dir, tuple(file_rel.split("/")))):
            errors.append(f"Missing or case-mismatched post file: {file_rel}")
            continue
        errors.extend(
            _check_html_content(
                file_rel,
                raw.decode("utf-8", errors="replace"),
                require_back_link=True,
                enforce_non_speculative_content=True,
                expected_posts=expected_posts,
                target_exists_fn=_target_exists,
                site_dir_for_resolve=disk_site_dir,
            )
        )

    # Validate index.html presence, links, IDs, and optional freshness against topics.json
    index_raw = files_map.get("index.html")
    if index_raw is None:
        errors.append("Missing index.html")
    else:
        index_text = index_raw.decode("utf-8", errors="replace")
        errors.extend(
            _check_html_content(
                "index.html",
                index_text,
                require_back_link=False,
                enforce_non_speculative_content=False,
                expected_posts=expected_posts,
                target_exists_fn=_target_exists,
                site_dir_for_resolve=disk_site_dir,
            )
        )
        if check_index_freshness:
            expected_index = build_index(data)
            norm_actual = BUILT_TS_RE.sub("最近构建：<TS>", index_text.replace("\r\n", "\n")).strip()
            norm_expected = BUILT_TS_RE.sub("最近构建：<TS>", expected_index.replace("\r\n", "\n")).strip()
            if norm_actual != norm_expected:
                errors.append("Staged index.html is stale / out of sync with staged data/topics.json (rebuild & re-stage)")

    return errors


def _collect_workspace_files(site_dir: Path) -> tuple[dict[str, bytes], list[str]]:
    files_map: dict[str, bytes] = {}
    dir_errors: list[str] = []
    for root, dirs, files in os.walk(site_dir, followlinks=False):
        rel_root = Path(root).relative_to(site_dir)
        if rel_root == Path("."):
            dirs[:] = [d for d in dirs if d != ".git"]
            for d in list(dirs):
                dpath = Path(root) / d
                if dpath.is_symlink():
                    dir_errors.append(f"Symlink directory not allowed in site/: {d}/")
                    dirs.remove(d)
                elif d.lower() not in ALLOWED_TOP_DIRS or d != d.lower():
                    dir_errors.append(f"Directory not in public-site whitelist: {d}/")
        else:
            for d in list(dirs):
                bad_dir = (rel_root / d).as_posix()
                dir_errors.append(f"Nested directory not allowed in site/: {bad_dir}/")
            dirs[:] = []

        for fname in files:
            rel_posix = (rel_root / fname).as_posix() if rel_root != Path(".") else fname
            fpath = Path(root) / fname
            if fpath.is_symlink():
                dir_errors.append(f"Symlink file not allowed in site/: {rel_posix}")
                continue
            try:
                files_map[rel_posix] = fpath.read_bytes()
            except OSError as exc:
                dir_errors.append(f"Failed to read {rel_posix}: {exc}")
    return files_map, dir_errors


def validate(data: dict, site_dir: Path = SITE_DIR) -> list[str]:
    files_map, dir_errors = _collect_workspace_files(site_dir)
    return dir_errors + _validate_snapshot(data, files_map, disk_site_dir=site_dir, check_index_freshness=False)


def _git_run(site_dir: Path, args: list[str], binary: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", str(site_dir), *args],
        capture_output=True,
        text=not binary,
        encoding=None if binary else "utf-8",
        errors=None if binary else "replace",
    )


def validate_staged_index(site_dir: Path = SITE_DIR) -> tuple[list[str], dict | None, int]:
    """Validate the ACTUAL Git staging index snapshot (no rebuild, rejects empty commit & workspace/index drift)."""
    errors: list[str] = []

    diff_cached = _git_run(site_dir, ["diff", "--cached", "--name-only"])
    if diff_cached.returncode != 0:
        return [f"git diff --cached failed: {diff_cached.stderr.strip()}"], None, 0
    staged_changes = [ln.strip() for ln in diff_cached.stdout.splitlines() if ln.strip()]
    if not staged_changes:
        return ["Staging area is empty: nothing staged to commit"], None, 0

    # Refuse unstaged modifications or untracked files inside site/ so staged snapshot == workspace
    porcelain = _git_run(site_dir, ["status", "--porcelain=v1", "-uall"])
    if porcelain.returncode != 0:
        return [f"git status failed: {porcelain.stderr.strip()}"], None, len(staged_changes)
    for ln in porcelain.stdout.splitlines():
        if len(ln) < 4:
            continue
        x, y, path_str = ln[0], ln[1], ln[3:]
        if x == "?" or y == "?":
            errors.append(f"Untracked file in site/ must be staged or removed before commit: {path_str}")
        elif y != " ":
            errors.append(f"Unstaged workspace drift for '{path_str}' (working tree differs from staged index)")

    # Read complete staged index snapshot atomically by object OID (`git ls-files -s -z` + `git cat-file blob <oid>`)
    ls_files = _git_run(site_dir, ["ls-files", "-s", "-z"], binary=True)
    if ls_files.returncode != 0:
        err_txt = ls_files.stderr.decode("utf-8", errors="replace").strip()
        return errors + [f"git ls-files -s -z failed: {err_txt}"], None, len(staged_changes)

    index_entries: list[tuple[str, str, str]] = []
    for raw_rec in ls_files.stdout.split(b"\x00"):
        if not raw_rec:
            continue
        if b"\t" not in raw_rec:
            errors.append(f"Malformed git ls-files entry: {raw_rec!r}")
            continue
        meta_b, path_b = raw_rec.split(b"\t", 1)
        meta_parts = meta_b.decode("ascii", errors="replace").split()
        rel_posix = path_b.decode("utf-8", errors="replace")
        if len(meta_parts) < 3:
            errors.append(f"Malformed git index metadata for {rel_posix}: {meta_parts}")
            continue
        mode, oid, stage = meta_parts[0], meta_parts[1], meta_parts[2]
        if stage != "0":
            errors.append(f"Unmerged conflict entry in Git index: {rel_posix}")
            continue
        if mode not in ALLOWED_GIT_MODES:
            errors.append(f"Disallowed Git index mode {mode} (symlink/submodule forbidden): {rel_posix}")
            continue
        index_entries.append((mode, oid, rel_posix))

    files_map: dict[str, bytes] = {}
    for _mode, oid, rel_posix in index_entries:
        blob = _git_run(site_dir, ["cat-file", "blob", oid], binary=True)
        if blob.returncode != 0:
            errors.append(f"Failed to read staged blob {oid} for '{rel_posix}'")
            continue
        files_map[rel_posix] = blob.stdout

    raw_topics = files_map.get("data/topics.json")
    if raw_topics is None:
        return errors + ["Staged Git index missing data/topics.json"], None, len(staged_changes)

    try:
        staged_data = json.loads(raw_topics.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return errors + [f"Staged data/topics.json is invalid JSON: {exc}"], None, len(staged_changes)

    errors.extend(
        _validate_snapshot(staged_data, files_map, disk_site_dir=None, check_index_freshness=True)
    )
    return errors, staged_data, len(staged_changes)


def _atomic_write_index(index_path: Path, content: str) -> None:
    """Safely write index.html via same-directory temp file + os.replace, refusing symlink targets first."""
    if index_path.parent.is_symlink():
        raise ValueError(f"Refusing to write inside symlink directory: {index_path.parent}")
    if index_path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink output: {index_path}")
    if index_path.exists() and not index_path.is_file():
        raise ValueError(f"Refusing to overwrite non-regular output path: {index_path}")

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=str(index_path.parent),
            prefix=".index.html.",
            suffix=".tmp",
            delete=False,
        ) as tf:
            tmp_path = Path(tf.name)
            tf.write(content)
            tf.flush()
            os.fsync(tf.fileno())
        if index_path.is_symlink():
            raise ValueError(f"Refusing to replace symlink output: {index_path}")
        os.replace(tmp_path, index_path)
        tmp_path = None
    finally:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build site/index.html and run strict public-site checks.")
    parser.add_argument(
        "--check-staged",
        action="store_true",
        help="Validate actual Git staging index contents (automatically skips rebuilding index.html; rejects empty commit).",
    )
    parser.add_argument("--no-build", action="store_true", help="Skip rewriting index.html and run workspace validation only.")
    args = parser.parse_args(argv)

    if args.check_staged:
        errors, staged_data, staged_count = validate_staged_index(SITE_DIR)
        if errors:
            print("STAGED VALIDATION FAILED:", file=sys.stderr)
            for err in errors:
                print(f"  - {err}", file=sys.stderr)
            return 1
        pub_n = len((staged_data or {}).get("published", []))
        back_n = len((staged_data or {}).get("backlog", []))
        print(
            f"OK: Verified staged Git index snapshot ({staged_count} staged change(s), "
            f"{pub_n} published, {back_n} backlog) without rebuilding index.html."
        )
        return 0

    data = load_data()
    if not args.no_build:
        try:
            _atomic_write_index(INDEX_FILE, build_index(data))
        except (OSError, ValueError) as exc:
            print(f"VALIDATION FAILED:\n  - {exc}", file=sys.stderr)
            return 1

    errors = validate(data, site_dir=SITE_DIR)
    if errors:
        print("VALIDATION FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    if args.no_build:
        print(
            f"OK: Verified workspace ({len(data.get('published', []))} published, "
            f"{len(data.get('backlog', []))} backlog) without rebuilding index.html."
        )
    else:
        print(
            f"OK: Built index.html ({len(data.get('published', []))} published, "
            f"{len(data.get('backlog', []))} backlog) and passed strict whitelist & integrity checks."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
