"""Shared models, safe HTTP/DoH helpers, and dashboard integration for `strawberry`."""

from __future__ import annotations

import datetime
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional, Tuple

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
DASHBOARD_MARKER = "__STRAWBERRY_DASHBOARD__:"


@dataclass
class Finding:
    severity: str  # critical | high | medium | low | info
    tool: str
    title: str
    detail: str
    patch: str

    def to_dict(self) -> Dict[str, str]:
        return asdict(self)


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def extract_host_and_url(target: str) -> Tuple[str, str]:
    """Accept either a domain (`mathematica.vercel.app`) or full URL (`https://...`)."""
    raw = target.strip()
    if not raw:
        raise ValueError("target must not be empty")
    if "://" not in raw:
        url = f"https://{raw}"
    else:
        url = raw
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"invalid HTTP/HTTPS target: {target}")
    return parsed.hostname.lower(), url


def http_request(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    body: Optional[bytes] = None,
    timeout: float = 12.0,
    follow_redirects: bool = True,
    max_bytes: int = 1024 * 1024,
) -> Dict[str, Any]:
    """Safe stdlib HTTP request honoring `krunbox`'s HTTP_PROXY/HTTPS_PROXY."""
    req_headers = {
        "User-Agent": "strawberry-appsec/0.1 (krunbox defensive auditor)",
        "Accept": "*/*",
    }
    if headers:
        req_headers.update(headers)

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, hdrs, newurl):
            return None

    opener = (
        urllib.request.build_opener()
        if follow_redirects
        else urllib.request.build_opener(NoRedirect())
    )
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
    t0 = time.monotonic()
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(max_bytes)
            return {
                "ok": True,
                "status": getattr(resp, "status", 200) or 200,
                "final_url": resp.geturl() or url,
                "headers": {k: v for k, v in resp.headers.items()},
                "set_cookies": resp.headers.get_all("Set-Cookie") or [],
                "body": raw.decode("utf-8", errors="replace"),
                "bytes": len(raw),
                "latency_ms": int((time.monotonic() - t0) * 1000),
                "error": None,
            }
    except urllib.error.HTTPError as e:
        raw = b""
        try:
            raw = e.read(min(max_bytes, 65536))
        except Exception:
            pass
        hdrs = {k: v for k, v in e.headers.items()} if e.headers else {}
        cookies = e.headers.get_all("Set-Cookie") if e.headers else []
        return {
            "ok": False,
            "status": int(e.code),
            "final_url": e.geturl() or url,
            "headers": hdrs,
            "set_cookies": cookies or [],
            "body": raw.decode("utf-8", errors="replace"),
            "bytes": len(raw),
            "latency_ms": int((time.monotonic() - t0) * 1000),
            "error": f"HTTP {e.code} {e.reason}",
        }
    except Exception as e:
        return {
            "ok": False,
            "status": 0,
            "final_url": url,
            "headers": {},
            "set_cookies": [],
            "body": "",
            "bytes": 0,
            "latency_ms": int((time.monotonic() - t0) * 1000),
            "error": str(e),
        }


def doh_query(name: str, rtype: str, timeout: float = 8.0) -> Dict[str, Any]:
    """Query DNS records over DNS-over-HTTPS JSON API (works reliably through HTTP proxies)."""
    qname = urllib.parse.quote(name.strip("."))
    qtype = urllib.parse.quote(rtype.upper())
    endpoints = [
        f"https://1.1.1.1/dns-query?name={qname}&type={qtype}",
        f"https://dns.google/resolve?name={qname}&type={qtype}",
    ]
    last_err = "DoH query failed"
    for endpoint in endpoints:
        res = http_request(
            endpoint,
            headers={"Accept": "application/dns-json"},
            timeout=timeout,
            max_bytes=131072,
        )
        if res["ok"] and res["body"]:
            try:
                data = json.loads(res["body"])
                answers = []
                for ans in data.get("Answer") or []:
                    answers.append(
                        {
                            "name": str(ans.get("name", "")).rstrip("."),
                            "type": ans.get("type"),
                            "ttl": int(ans.get("TTL", 0)),
                            "data": str(ans.get("data", "")).strip('"'),
                        }
                    )
                return {
                    "ok": True,
                    "status_code": int(data.get("Status", 0)),
                    "ad": bool(data.get("AD", False)),
                    "answers": answers,
                    "resolver": endpoint.split("/")[2],
                }
            except Exception as e:
                last_err = str(e)
        else:
            last_err = res.get("error") or "HTTP error"
    return {"ok": False, "status_code": -1, "ad": False, "answers": [], "error": last_err}


def save_json_and_md(out_dir: str, stem: str, payload: Dict[str, Any], md_text: str) -> Dict[str, str]:
    os.makedirs(out_dir, exist_ok=True)
    json_path = os.path.join(out_dir, f"{stem}.json")
    md_path = os.path.join(out_dir, f"{stem}.md")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
        f.write("\n")
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(md_text)
    return {"json": json_path, "markdown": md_path}


def emit_dashboard_update(
    tool: str,
    target: str,
    summary: str,
    findings: List[Dict[str, str]],
) -> None:
    """Emit a single-line structured marker that `krunbox mcp` captures to refresh the
    separate read-only `krunbox dashboard` sub-terminal live."""
    event = {
        "tool": tool,
        "target": target,
        "summary": summary,
        "findings": findings[:25],
    }
    print(f"{DASHBOARD_MARKER}{json.dumps(event, separators=(',', ':'))}")


def normalize_headers(headers: Dict[str, str]) -> Dict[str, str]:
    return {k.lower(): v for k, v in headers.items()}


def sort_findings(findings: List[Dict[str, str]]) -> List[Dict[str, str]]:
    return sorted(
        findings,
        key=lambda f: (SEVERITY_ORDER.get(f.get("severity", "info").lower(), 9), f.get("tool", ""), f.get("title", "")),
    )


def strip_html_tags(html: str) -> str:
    return re.sub(r"<[^>]+>", " ", html)
