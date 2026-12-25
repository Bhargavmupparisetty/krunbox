"""strawberry.tools.crawler — BFS same-origin web crawler, link-graph builder,
and detailed sitemap generator (`sitemap.json`, `sitemap.md`, `sitemap.xml`).

Zero external dependencies (pure Python 3 standard library) so it runs cleanly
inside the hardware-isolated Alpine Linux `krunbox` microVM.
"""

from __future__ import annotations

import collections
import datetime
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Dict, List, Optional, Set, Tuple
from xml.sax.saxutils import escape as xml_escape

ASSET_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp",
    ".css", ".js", ".mjs", ".cjs", ".map", ".wasm",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp3", ".mp4", ".webm", ".ogg", ".wav",
    ".pdf", ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z",
    ".json", ".xml", ".txt", ".csv",
}

SKIP_SCHEMES = ("mailto:", "tel:", "javascript:", "data:", "blob:", "about:")


@dataclass
class ExtractedLink:
    href: str
    text: str


@dataclass
class PageRecord:
    url: str
    final_url: str
    path: str
    status: int
    content_type: str
    depth: int
    title: str
    description: str
    headings: List[str]
    word_count: int
    latency_ms: int
    outgoing_internal: List[str] = field(default_factory=list)
    incoming_from: List[str] = field(default_factory=list)
    external_links: List[str] = field(default_factory=list)
    assets: List[str] = field(default_factory=list)
    error: Optional[str] = None


class PageHTMLParser(HTMLParser):
    """Extracts title, meta description, headings, visible word count, links, and assets."""

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.title_parts: List[str] = []
        self.description: str = ""
        self.headings: List[str] = []
        self.links: List[ExtractedLink] = []
        self.assets: List[str] = []
        self.text_chunks: List[str] = []

        self._skip_depth = 0
        self._in_title = False
        self._in_heading: Optional[str] = None
        self._heading_buf: List[str] = []
        self._in_anchor = False
        self._anchor_href: Optional[str] = None
        self._anchor_buf: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if tag == "base" and attr_map.get("href"):
            self.base_url = urllib.parse.urljoin(self.base_url, attr_map["href"].strip())
            return

        if tag in ("script", "style", "noscript", "svg"):
            self._skip_depth += 1
            if tag == "script" and attr_map.get("src"):
                self.assets.append(urllib.parse.urljoin(self.base_url, attr_map["src"].strip()))
            return

        if tag == "title":
            self._in_title = True
        elif tag == "meta":
            name = attr_map.get("name", "").lower()
            prop = attr_map.get("property", "").lower()
            if name == "description" or prop == "og:description":
                if not self.description and attr_map.get("content"):
                    self.description = " ".join(attr_map["content"].split())
        elif tag in ("h1", "h2", "h3"):
            self._in_heading = tag
            self._heading_buf = []
        elif tag == "a":
            href = attr_map.get("href", "").strip()
            if href and not href.startswith("#") and not href.lower().startswith(SKIP_SCHEMES):
                self._in_anchor = True
                self._anchor_href = urllib.parse.urljoin(self.base_url, href)
                self._anchor_buf = []
        elif tag == "link":
            href = attr_map.get("href", "").strip()
            rel = attr_map.get("rel", "").lower()
            if href and not href.lower().startswith(SKIP_SCHEMES):
                resolved = urllib.parse.urljoin(self.base_url, href)
                if "stylesheet" in rel or "icon" in rel or "preload" in rel:
                    self.assets.append(resolved)
        elif tag in ("img", "iframe", "source"):
            src = attr_map.get("src", "").strip()
            if src and not src.lower().startswith(SKIP_SCHEMES):
                resolved = urllib.parse.urljoin(self.base_url, src)
                if tag == "iframe":
                    self.links.append(ExtractedLink(href=resolved, text="[iframe]"))
                else:
                    self.assets.append(resolved)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in ("script", "style", "noscript", "svg") and self._skip_depth > 0:
            self._skip_depth -= 1
            return

        if tag == "title":
            self._in_title = False
        elif tag == self._in_heading:
            text = " ".join("".join(self._heading_buf).split())
            if text:
                self.headings.append(f"{tag.upper()}: {text}")
            self._in_heading = None
            self._heading_buf = []
        elif tag == "a" and self._in_anchor:
            text = " ".join("".join(self._anchor_buf).split())
            if self._anchor_href:
                self.links.append(ExtractedLink(href=self._anchor_href, text=text or "[link]"))
            self._in_anchor = False
            self._anchor_href = None
            self._anchor_buf = []

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parts.append(data)
        if self._skip_depth == 0:
            cleaned = " ".join(data.split())
            if cleaned:
                self.text_chunks.append(cleaned)
                if self._in_heading:
                    self._heading_buf.append(cleaned + " ")
                if self._in_anchor:
                    self._anchor_buf.append(cleaned + " ")

    @property
    def title(self) -> str:
        return " ".join("".join(self.title_parts).split())

    @property
    def word_count(self) -> int:
        full = " ".join(self.text_chunks)
        return len(re.findall(r"[A-Za-z0-9]+", full))


def normalize_url(raw_url: str) -> Optional[str]:
    """Normalize an HTTP/HTTPS URL (strip fragments, normalize host/default ports/root slash)."""
    parsed = urllib.parse.urlsplit(raw_url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return None
    if not parsed.hostname:
        return None

    host = parsed.hostname.lower()
    port = parsed.port
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    netloc = f"{host}:{port}" if port else host

    # Collapse duplicate slashes and normalize dot segments in path
    path = parsed.path or "/"
    path = re.sub(r"/{2,}", "/", path)
    if not path.startswith("/"):
        path = "/" + path

    # Drop fragment, preserve query string
    return urllib.parse.urlunsplit((scheme, netloc, path, parsed.query, ""))


def url_path_label(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    path = parsed.path or "/"
    return f"{path}?{parsed.query}" if parsed.query else path


def is_asset_url(url: str) -> bool:
    path = urllib.parse.urlsplit(url).path.lower()
    _, ext = os.path.splitext(path)
    return ext in ASSET_EXTENSIONS


def is_same_scope(url: str, root_host: str, allow_subdomains: bool = False) -> bool:
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    if host == root_host:
        return True
    if allow_subdomains and host.endswith("." + root_host):
        return True
    return False


def fetch_page(url: str, timeout: float = 15.0) -> Tuple[int, str, str, str, int, Optional[str]]:
    """Fetch a URL and return (status, final_url, content_type, body, latency_ms, error)."""
    t0 = time.monotonic()
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "strawberry-crawler/0.1 (krunbox Agent OS)",
            "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200) or 200
            final_url = normalize_url(resp.geturl() or url) or url
            ctype = (resp.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            raw = resp.read(3 * 1024 * 1024)
            body = raw.decode("utf-8", errors="replace") if "html" in ctype or not ctype else ""
            ms = int((time.monotonic() - t0) * 1000)
            return status, final_url, ctype, body, ms, None
    except urllib.error.HTTPError as e:
        ms = int((time.monotonic() - t0) * 1000)
        return e.code, url, "", "", ms, f"HTTP {e.code} {e.reason}"
    except Exception as e:
        ms = int((time.monotonic() - t0) * 1000)
        return 0, url, "", "", ms, str(e)


def crawl_site(
    start_url: str,
    max_pages: int = 100,
    max_depth: int = 5,
    timeout: float = 15.0,
    delay_ms: int = 0,
    allow_subdomains: bool = False,
    fetcher=fetch_page,
) -> dict:
    """Crawl `start_url` using breadth-first search and build a complete sitemap & link graph."""
    norm_start = normalize_url(start_url)
    if not norm_start:
        raise ValueError(f"invalid start URL: {start_url}")

    root_host = (urllib.parse.urlsplit(norm_start).hostname or "").lower()
    started = time.monotonic()

    queue: collections.deque[Tuple[str, int]] = collections.deque([(norm_start, 0)])
    queued_or_visited: Set[str] = {norm_start}

    pages: Dict[str, PageRecord] = {}
    edges: List[Dict[str, str]] = []
    seen_edges: Set[Tuple[str, str]] = set()
    external_map: Dict[str, Set[str]] = collections.defaultdict(set)
    broken_links: List[Dict[str, object]] = []
    incoming_map: Dict[str, Set[str]] = collections.defaultdict(set)

    while queue and len(pages) < max_pages:
        current_url, depth = queue.popleft()
        if delay_ms > 0 and pages:
            time.sleep(delay_ms / 1000.0)

        status, final_url, ctype, body, latency_ms, err = fetcher(current_url, timeout)

        # Canonicalize redirect target inside same scope
        canonical = final_url if is_same_scope(final_url, root_host, allow_subdomains) else current_url
        if canonical != current_url:
            queued_or_visited.add(canonical)

        rec = PageRecord(
            url=canonical,
            final_url=final_url,
            path=url_path_label(canonical),
            status=status,
            content_type=ctype,
            depth=depth,
            title="",
            description="",
            headings=[],
            word_count=0,
            latency_ms=latency_ms,
            error=err,
        )

        if err or status >= 400 or status == 0:
            broken_links.append({
                "url": canonical,
                "path": rec.path,
                "status": status,
                "error": err or f"HTTP {status}",
                "linked_from": sorted(incoming_map.get(canonical, set())),
            })
            pages[canonical] = rec
            continue

        if body:
            parser = PageHTMLParser(final_url)
            parser.feed(body)
            rec.title = parser.title or rec.path
            rec.description = parser.description
            rec.headings = parser.headings[:20]
            rec.word_count = parser.word_count

            # Deduplicate assets
            seen_assets: Set[str] = set()
            for asset in parser.assets:
                na = normalize_url(asset)
                if na and na not in seen_assets:
                    seen_assets.add(na)
                    rec.assets.append(na)

            # Process links
            seen_out_int: Set[str] = set()
            seen_out_ext: Set[str] = set()
            for link in parser.links:
                target = normalize_url(link.href)
                if not target:
                    continue
                if is_same_scope(target, root_host, allow_subdomains):
                    if is_asset_url(target):
                        if target not in seen_assets:
                            seen_assets.add(target)
                            rec.assets.append(target)
                        continue
                    if target not in seen_out_int:
                        seen_out_int.add(target)
                        rec.outgoing_internal.append(target)
                    incoming_map[target].add(canonical)
                    edge_key = (canonical, target)
                    if edge_key not in seen_edges:
                        seen_edges.add(edge_key)
                        edges.append({
                            "from": rec.path,
                            "to": url_path_label(target),
                            "from_url": canonical,
                            "to_url": target,
                            "anchor_text": link.text[:80],
                        })
                    if depth + 1 <= max_depth and target not in queued_or_visited:
                        queued_or_visited.add(target)
                        queue.append((target, depth + 1))
                else:
                    if target not in seen_out_ext:
                        seen_out_ext.add(target)
                        rec.external_links.append(target)
                    external_map[target].add(rec.path)

        pages[canonical] = rec

    # Backfill incoming links (backlinks) onto every crawled page & broken link entry
    for url, rec in pages.items():
        rec.incoming_from = sorted(incoming_map.get(url, set()))
    for b in broken_links:
        b["linked_from"] = sorted(incoming_map.get(str(b["url"]), set()))

    elapsed_ms = int((time.monotonic() - started) * 1000)
    ordered_pages = sorted(pages.values(), key=lambda p: (p.depth, p.path))

    return {
        "tool": "strawberry.crawler",
        "version": "0.1.0",
        "crawled_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "summary": {
            "start_url": norm_start,
            "host": root_host,
            "pages_crawled": len(ordered_pages),
            "internal_connections": len(edges),
            "external_links": len(external_map),
            "broken_links": len(broken_links),
            "max_depth_reached": max((p.depth for p in ordered_pages), default=0),
            "elapsed_ms": elapsed_ms,
        },
        "pages": [
            {
                "url": p.url,
                "path": p.path,
                "status": p.status,
                "depth": p.depth,
                "title": p.title,
                "description": p.description,
                "headings": p.headings,
                "word_count": p.word_count,
                "latency_ms": p.latency_ms,
                "outgoing_internal": [url_path_label(u) for u in p.outgoing_internal],
                "incoming_from": [url_path_label(u) for u in p.incoming_from],
                "external_links": p.external_links,
                "assets_count": len(p.assets),
                "error": p.error,
            }
            for p in ordered_pages
        ],
        "edges": edges,
        "external_links": [
            {"url": ext_url, "linked_from": sorted(sources)}
            for ext_url, sources in sorted(external_map.items())
        ],
        "broken_links": broken_links,
    }


def render_ascii_tree(sitemap: dict) -> str:
    """Render a crisp ASCII hierarchy + page connection map for terminal display."""
    s = sitemap["summary"]
    lines = [
        f"STRAWBERRY SITEMAP — {s['start_url']}",
        f"Pages: {s['pages_crawled']} | Connections: {s['internal_connections']} | External: {s['external_links']} | Broken: {s['broken_links']} | Depth: {s['max_depth_reached']} | Time: {s['elapsed_ms']}ms",
        "",
        "Site Structure & Page Connections:",
    ]

    pages = sitemap["pages"]
    for idx, p in enumerate(pages):
        is_last = idx == len(pages) - 1
        branch = "└── " if is_last else "├── "
        indent = "  " * p["depth"]
        status_tag = f"[{p['status']}]" if p["status"] else "[ERR]"
        title = p["title"] or "(untitled)"
        lines.append(f"{indent}{branch}{status_tag} {p['path']} — {title} ({p['word_count']} words)")
        out_links = p["outgoing_internal"]
        if out_links:
            preview = ", ".join(out_links[:6])
            more = f" (+{len(out_links) - 6} more)" if len(out_links) > 6 else ""
            lines.append(f"{indent}      ↳ links to: {preview}{more}")

    if sitemap["broken_links"]:
        lines.append("")
        lines.append("Broken Links:")
        for b in sitemap["broken_links"]:
            lines.append(f"  ✗ [{b['status']}] {b['path']} ({b['error']})")

    return "\n".join(lines) + "\n"


def render_markdown_sitemap(sitemap: dict) -> str:
    """Render a comprehensive Markdown report with Mermaid page-connection graph."""
    s = sitemap["summary"]
    out = [
        f"# Strawberry Sitemap Report: `{s['host']}`",
        "",
        f"- **Start URL:** {s['start_url']}",
        f"- **Crawled At (UTC):** {sitemap['crawled_at_utc']}",
        f"- **Pages Crawled:** {s['pages_crawled']}",
        f"- **Internal Page Connections:** {s['internal_connections']}",
        f"- **External Links:** {s['external_links']}",
        f"- **Broken Links:** {s['broken_links']}",
        f"- **Max Depth:** {s['max_depth_reached']}",
        f"- **Elapsed:** {s['elapsed_ms']} ms",
        "",
        "## Page Connection Graph",
        "",
        "```mermaid",
        "flowchart LR",
    ]

    # Assign stable Mermaid node IDs
    node_ids: Dict[str, str] = {}
    for idx, p in enumerate(sitemap["pages"]):
        nid = f"P{idx}"
        node_ids[p["path"]] = nid
        label = (p["title"] or p["path"]).replace('"', "'")
        if len(label) > 42:
            label = label[:39] + "..."
        out.append(f'    {nid}["{p["path"]}\\n{label}"]')

    for edge in sitemap["edges"]:
        src = node_ids.get(edge["from"])
        dst = node_ids.get(edge["to"])
        if src and dst and src != dst:
            out.append(f"    {src} --> {dst}")

    out.extend([
        "```",
        "",
        "## Detailed Page Inventory",
        "",
        "| Depth | Status | Path | Title | Words | Outgoing | Backlinks | Latency |",
        "| :---: | :---: | :--- | :--- | :---: | :---: | :---: | :---: |",
    ])

    for p in sitemap["pages"]:
        title = (p["title"] or "-").replace("|", "\\|")
        out.append(
            f"| {p['depth']} | {p['status']} | `{p['path']}` | {title} | {p['word_count']} | {len(p['outgoing_internal'])} | {len(p['incoming_from'])} | {p['latency_ms']}ms |"
        )

    out.append("")
    out.append("## Per-Page Connections & Structure")
    out.append("")
    for p in sitemap["pages"]:
        out.append(f"### `{p['path']}` — {p['title'] or '(untitled)'}")
        out.append(f"- **URL:** {p['url']} (`HTTP {p['status']}`, depth `{p['depth']}`, `{p['word_count']}` words)")
        if p["description"]:
            out.append(f"- **Description:** {p['description']}")
        if p["headings"]:
            out.append(f"- **Headings:** {', '.join(p['headings'][:8])}")
        if p["outgoing_internal"]:
            out.append(f"- **Links To ({len(p['outgoing_internal'])}):** " + ", ".join(f"`{x}`" for x in p["outgoing_internal"]))
        if p["incoming_from"]:
            out.append(f"- **Linked From ({len(p['incoming_from'])}):** " + ", ".join(f"`{x}`" for x in p["incoming_from"]))
        if p["external_links"]:
            out.append(f"- **External Links ({len(p['external_links'])}):** " + ", ".join(p["external_links"][:10]))
        out.append("")

    if sitemap["external_links"]:
        out.append("## External Links Summary")
        out.append("")
        for ext in sitemap["external_links"]:
            sources = ", ".join(f"`{x}`" for x in ext["linked_from"])
            out.append(f"- {ext['url']} *(from {sources})*")
        out.append("")

    if sitemap["broken_links"]:
        out.append("## Broken Links")
        out.append("")
        for b in sitemap["broken_links"]:
            sources = ", ".join(f"`{x}`" for x in b["linked_from"]) or "start URL"
            out.append(f"- **`HTTP {b['status']}`** `{b['path']}` — {b['error']} *(linked from {sources})*")
        out.append("")

    return "\n".join(out)


def render_xml_sitemap(sitemap: dict) -> str:
    """Render a standard W3C XML sitemap (`sitemap.xml`)."""
    today = sitemap["crawled_at_utc"][:10]
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ]
    for p in sitemap["pages"]:
        if 200 <= p["status"] < 400:
            priority = max(0.3, round(1.0 - 0.15 * p["depth"], 2))
            lines.append("  <url>")
            lines.append(f"    <loc>{xml_escape(p['url'])}</loc>")
            lines.append(f"    <lastmod>{today}</lastmod>")
            lines.append(f"    <priority>{priority:.2f}</priority>")
            lines.append("  </url>")
    lines.append("</urlset>")
    return "\n".join(lines) + "\n"


def write_sitemap_artifacts(sitemap: dict, out_dir: str) -> Dict[str, str]:
    """Write `sitemap.json`, `sitemap.md`, and `sitemap.xml` into `out_dir`."""
    os.makedirs(out_dir, exist_ok=True)
    json_path = os.path.join(out_dir, "sitemap.json")
    md_path = os.path.join(out_dir, "sitemap.md")
    xml_path = os.path.join(out_dir, "sitemap.xml")

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(sitemap, f, indent=2)
        f.write("\n")
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(render_markdown_sitemap(sitemap))
    with open(xml_path, "w", encoding="utf-8") as f:
        f.write(render_xml_sitemap(sitemap))

    return {
        "json": json_path,
        "markdown": md_path,
        "xml": xml_path,
    }
