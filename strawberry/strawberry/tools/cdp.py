"""strawberry.tools.cdp — Pure-Python Chrome DevTools Protocol (CDP) client & analyzer.

Launches real Headless Chromium inside the `krunbox` microVM with `--remote-debugging-port`,
connects via a built-in RFC 6455 WebSocket client (zero external dependencies), and inspects:
  - Network requests, responses, status codes, MIME types, sizes, headers, XHR/Fetch & failures
  - Cookies & security attribute audit (HttpOnly, Secure, SameSite)
  - Storage (localStorage, sessionStorage)
  - Console logs & uncaught JS runtime exceptions
  - TLS certificate details & HTTP security headers audit (CSP, HSTS, X-Frame-Options, etc.)
  - Performance metrics (JS Heap, DOM nodes, navigation timing)
  - Rendered post-JS DOM, arbitrary JS evaluation (`Runtime.evaluate`), & PNG screenshots
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

SECURITY_HEADERS = [
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
]


# ---------------------------------------------------------------------------
# Pure-Python RFC 6455 WebSocket Client (zero external deps)
# ---------------------------------------------------------------------------


def encode_ws_frame(payload: bytes, opcode: int = 0x1, mask: bool = True) -> bytes:
    """Encode a single RFC 6455 WebSocket frame (client frames MUST be masked)."""
    header = bytearray()
    header.append(0x80 | (opcode & 0x0F))  # FIN=1
    length = len(payload)
    mask_bit = 0x80 if mask else 0x00

    if length < 126:
        header.append(mask_bit | length)
    elif length < 65536:
        header.append(mask_bit | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(mask_bit | 127)
        header.extend(struct.pack("!Q", length))

    if mask:
        mask_key = os.urandom(4)
        header.extend(mask_key)
        masked = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
        return bytes(header) + masked
    return bytes(header) + payload


def decode_ws_frame_from_bytes(buf: bytes) -> Optional[Tuple[bool, int, bytes, int]]:
    """Decode one WebSocket frame from `buf`, returning (fin, opcode, payload, consumed) or None."""
    if len(buf) < 2:
        return None
    b0, b1 = buf[0], buf[1]
    fin = bool(b0 & 0x80)
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    length = b1 & 0x7F
    pos = 2

    if length == 126:
        if len(buf) < pos + 2:
            return None
        length = struct.unpack("!H", buf[pos : pos + 2])[0]
        pos += 2
    elif length == 127:
        if len(buf) < pos + 8:
            return None
        length = struct.unpack("!Q", buf[pos : pos + 8])[0]
        pos += 8

    mask_key = b""
    if masked:
        if len(buf) < pos + 4:
            return None
        mask_key = buf[pos : pos + 4]
        pos += 4

    if len(buf) < pos + length:
        return None
    payload = buf[pos : pos + length]
    if masked:
        payload = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
    return fin, opcode, payload, pos + length


class CdpWebSocket:
    """Minimal blocking WebSocket client tailored for local Chromium DevTools endpoints."""

    def __init__(self, ws_url: str, timeout: float = 15.0) -> None:
        parsed = urllib.parse.urlsplit(ws_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self._buf = bytearray()

        key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = base64.b64encode(
            hashlib.sha1((key + WS_GUID).encode("ascii")).digest()
        ).decode("ascii")

        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode("ascii"))

        # Read HTTP upgrade response headers
        while b"\r\n\r\n" not in self._buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("WebSocket handshake closed prematurely")
            self._buf.extend(chunk)

        sep = self._buf.index(b"\r\n\r\n")
        head = bytes(self._buf[:sep]).decode("latin-1")
        del self._buf[: sep + 4]

        if "101" not in head.splitlines()[0]:
            raise ConnectionError(f"WebSocket upgrade rejected: {head.splitlines()[0]}")
        if expected_accept not in head:
            raise ConnectionError("WebSocket Sec-WebSocket-Accept mismatch")

    def send_text(self, text: str) -> None:
        self.sock.sendall(encode_ws_frame(text.encode("utf-8"), opcode=0x1, mask=True))

    def recv_message(self, timeout: Optional[float] = None) -> Optional[str]:
        """Receive one complete WebSocket text message (handling fragmentation & pings)."""
        old_timeout = self.sock.gettimeout()
        if timeout is not None:
            self.sock.settimeout(timeout)
        try:
            fragments: List[bytes] = []
            while True:
                decoded = decode_ws_frame_from_bytes(bytes(self._buf))
                while decoded is None:
                    chunk = self.sock.recv(65536)
                    if not chunk:
                        return None
                    self._buf.extend(chunk)
                    decoded = decode_ws_frame_from_bytes(bytes(self._buf))

                fin, opcode, payload, consumed = decoded
                del self._buf[:consumed]

                if opcode == 0x8:  # Close
                    return None
                if opcode == 0x9:  # Ping -> send Pong
                    self.sock.sendall(encode_ws_frame(payload, opcode=0xA, mask=True))
                    continue
                if opcode == 0xA:  # Pong
                    continue

                fragments.append(payload)
                if fin:
                    return b"".join(fragments).decode("utf-8", errors="replace")
        except socket.timeout:
            return None
        finally:
            self.sock.settimeout(old_timeout)

    def close(self) -> None:
        try:
            self.sock.sendall(encode_ws_frame(b"", opcode=0x8, mask=True))
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# CDP Session Controller
# ---------------------------------------------------------------------------


class CdpClient:
    """High-level Chrome DevTools Protocol RPC + event collector."""

    def __init__(self, ws_url: str, timeout: float = 20.0) -> None:
        self.ws = CdpWebSocket(ws_url, timeout=timeout)
        self._next_id = 0
        self.events: List[Dict[str, Any]] = []

    def call(
        self, method: str, params: Optional[Dict[str, Any]] = None, timeout: float = 15.0
    ) -> Dict[str, Any]:
        self._next_id += 1
        call_id = self._next_id
        payload: Dict[str, Any] = {"id": call_id, "method": method}
        if params:
            payload["params"] = params
        self.ws.send_text(json.dumps(payload))

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            remaining = max(0.05, deadline - time.monotonic())
            raw = self.ws.recv_message(timeout=remaining)
            if raw is None:
                continue
            msg = json.loads(raw)
            if msg.get("id") == call_id:
                if "error" in msg:
                    raise RuntimeError(f"CDP {method} error: {msg['error']}")
                return msg.get("result", {})
            if "method" in msg:
                self.events.append(msg)

        raise TimeoutError(f"Timed out waiting for CDP response to {method}")

    def drain_events(self, duration_secs: float = 1.5, stop_on_event: Optional[str] = None) -> None:
        """Collect incoming CDP events for up to `duration_secs` (or until `stop_on_event`)."""
        deadline = time.monotonic() + duration_secs
        while time.monotonic() < deadline:
            remaining = max(0.05, min(0.25, deadline - time.monotonic()))
            raw = self.ws.recv_message(timeout=remaining)
            if raw is None:
                continue
            msg = json.loads(raw)
            if "method" in msg:
                self.events.append(msg)
                if stop_on_event and msg["method"] == stop_on_event:
                    return

    def close(self) -> None:
        self.ws.close()


# ---------------------------------------------------------------------------
# Chromium Launcher
# ---------------------------------------------------------------------------


def find_chromium_binary() -> Optional[str]:
    for name in (
        "chromium",
        "chromium-browser",
        "google-chrome",
        "google-chrome-stable",
    ):
        found = shutil.which(name)
        if found:
            return found
    return None


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def fetch_cdp_page_ws_url(port: int, timeout: float = 15.0) -> Tuple[str, Dict[str, Any]]:
    """Wait until Chromium's DevTools HTTP endpoint responds and return (ws_url, version_info)."""
    deadline = time.monotonic() + timeout
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # Bypass proxy for localhost
    last_err = ""

    while time.monotonic() < deadline:
        try:
            with opener.open(f"http://127.0.0.1:{port}/json/version", timeout=1.5) as r:
                version_info = json.loads(r.read().decode("utf-8"))
            with opener.open(f"http://127.0.0.1:{port}/json/list", timeout=1.5) as r:
                targets = json.loads(r.read().decode("utf-8"))
            for t in targets:
                if t.get("type") == "page" and t.get("webSocketDebuggerUrl"):
                    return str(t["webSocketDebuggerUrl"]), version_info
        except Exception as e:
            last_err = str(e)
        time.sleep(0.15)

    raise RuntimeError(f"Chromium CDP endpoint on 127.0.0.1:{port} did not become ready ({last_err})")


# ---------------------------------------------------------------------------
# Analysis & Security Auditors
# ---------------------------------------------------------------------------


def audit_security_headers(headers: Dict[str, str]) -> Dict[str, Any]:
    lowered = {k.lower(): v for k, v in headers.items()}
    present: Dict[str, str] = {}
    missing: List[str] = []
    for h in SECURITY_HEADERS:
        if h in lowered and lowered[h].strip():
            present[h] = lowered[h].strip()
        else:
            missing.append(h)
    return {
        "present": present,
        "missing": missing,
        "score": f"{len(present)}/{len(SECURITY_HEADERS)}",
    }


def audit_cookies(cookies: List[Dict[str, Any]]) -> Dict[str, Any]:
    items = []
    warnings = []
    for c in cookies:
        name = str(c.get("name", ""))
        http_only = bool(c.get("httpOnly", False))
        secure = bool(c.get("secure", False))
        same_site = str(c.get("sameSite", "None/Unset"))
        issues = []
        if not http_only:
            issues.append("missing HttpOnly")
        if not secure:
            issues.append("missing Secure")
        if same_site.lower() in ("", "none/unset", "none"):
            issues.append(f"weak SameSite ({same_site})")
        if issues:
            warnings.append(f"Cookie '{name}' ({c.get('domain', '')}): {', '.join(issues)}")
        items.append(
            {
                "name": name,
                "domain": c.get("domain", ""),
                "path": c.get("path", "/"),
                "httpOnly": http_only,
                "secure": secure,
                "sameSite": same_site,
                "session": bool(c.get("session", False)),
                "size": int(c.get("size", 0)),
                "issues": issues,
            }
        )
    return {"count": len(items), "cookies": items, "warnings": warnings}


def aggregate_cdp_events(
    url: str,
    browser_version: str,
    events: List[Dict[str, Any]],
    cookies: List[Dict[str, Any]],
    storage: Dict[str, Any],
    dom_summary: Dict[str, Any],
    perf_metrics: Dict[str, float],
    eval_result: Any = None,
    screenshot_path: Optional[str] = None,
    elapsed_ms: int = 0,
) -> Dict[str, Any]:
    """Assemble captured raw CDP events & RPC results into a clean structured report."""
    requests_by_id: Dict[str, Dict[str, Any]] = {}
    console_logs: List[Dict[str, Any]] = []
    exceptions: List[Dict[str, Any]] = []
    main_doc_headers: Dict[str, str] = {}
    tls_details: Dict[str, Any] = {}

    for ev in events:
        method = ev.get("method", "")
        params = ev.get("params", {})

        if method == "Network.requestWillBeSent":
            rid = params.get("requestId", "")
            req = params.get("request", {})
            requests_by_id[rid] = {
                "requestId": rid,
                "url": req.get("url", ""),
                "method": req.get("method", "GET"),
                "resourceType": params.get("type", "Other"),
                "status": None,
                "mimeType": "",
                "protocol": "",
                "remoteIPAddress": "",
                "encodedBytes": 0,
                "failed": False,
                "errorText": None,
                "requestHeaders": req.get("headers", {}),
                "responseHeaders": {},
                "ts_start": params.get("timestamp", 0.0),
                "latency_ms": 0,
            }
        elif method == "Network.responseReceived":
            rid = params.get("requestId", "")
            resp = params.get("response", {})
            rec = requests_by_id.setdefault(
                rid,
                {
                    "requestId": rid,
                    "url": resp.get("url", ""),
                    "method": "GET",
                    "resourceType": params.get("type", "Other"),
                    "encodedBytes": 0,
                    "failed": False,
                    "errorText": None,
                    "requestHeaders": {},
                    "ts_start": params.get("timestamp", 0.0),
                },
            )
            rec["status"] = resp.get("status")
            rec["mimeType"] = resp.get("mimeType", "")
            rec["protocol"] = resp.get("protocol", "")
            rec["remoteIPAddress"] = resp.get("remoteIPAddress", "")
            rec["responseHeaders"] = resp.get("headers", {})
            ts_end = params.get("timestamp", rec.get("ts_start", 0.0))
            rec["latency_ms"] = max(0, int((ts_end - rec.get("ts_start", ts_end)) * 1000))

            if params.get("type") == "Document" and not main_doc_headers:
                main_doc_headers = dict(resp.get("headers", {}))
                sec = resp.get("securityDetails")
                if isinstance(sec, dict):
                    tls_details = {
                        "protocol": sec.get("protocol", ""),
                        "cipher": sec.get("cipher", ""),
                        "issuer": sec.get("issuer", ""),
                        "subjectName": sec.get("subjectName", ""),
                    }
        elif method == "Network.loadingFinished":
            rid = params.get("requestId", "")
            if rid in requests_by_id:
                requests_by_id[rid]["encodedBytes"] = int(params.get("encodedDataLength", 0))
        elif method == "Network.loadingFailed":
            rid = params.get("requestId", "")
            if rid in requests_by_id:
                requests_by_id[rid]["failed"] = True
                requests_by_id[rid]["errorText"] = params.get("errorText", "loadingFailed")
        elif method == "Runtime.consoleAPICalled":
            args = params.get("args", [])
            parts = []
            for a in args:
                if "value" in a:
                    parts.append(str(a["value"]))
                elif "description" in a:
                    parts.append(str(a["description"]))
                else:
                    parts.append(str(a.get("type", "")))
            console_logs.append(
                {
                    "level": params.get("type", "log"),
                    "text": " ".join(parts)[:500],
                }
            )
        elif method == "Runtime.exceptionThrown":
            details = params.get("exceptionDetails", {})
            exc = details.get("exception", {})
            exceptions.append(
                {
                    "text": details.get("text", ""),
                    "description": exc.get("description", ""),
                    "url": details.get("url", ""),
                    "line": details.get("lineNumber", 0),
                    "column": details.get("columnNumber", 0),
                }
            )

    net_list = list(requests_by_id.values())
    for item in net_list:
        item.pop("ts_start", None)

    by_type: Dict[str, int] = {}
    failed_requests = []
    api_calls = []
    total_bytes = 0
    for item in net_list:
        rt = str(item.get("resourceType", "Other"))
        by_type[rt] = by_type.get(rt, 0) + 1
        total_bytes += int(item.get("encodedBytes", 0))
        if item.get("failed") or (item.get("status") is not None and int(item["status"]) >= 400):
            failed_requests.append(
                {
                    "url": item["url"],
                    "status": item.get("status"),
                    "error": item.get("errorText"),
                }
            )
        if rt in ("XHR", "Fetch"):
            api_calls.append(
                {
                    "method": item["method"],
                    "url": item["url"],
                    "status": item.get("status"),
                    "mimeType": item.get("mimeType"),
                    "bytes": item.get("encodedBytes", 0),
                    "latency_ms": item.get("latency_ms", 0),
                }
            )

    cookie_audit = audit_cookies(cookies)
    sec_headers = audit_security_headers(main_doc_headers)

    return {
        "tool": "strawberry.cdp",
        "version": "0.1.0",
        "inspected_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target_url": url,
        "browser": browser_version,
        "elapsed_ms": elapsed_ms,
        "summary": {
            "total_requests": len(net_list),
            "total_transfer_bytes": total_bytes,
            "failed_requests": len(failed_requests),
            "api_xhr_fetch_calls": len(api_calls),
            "cookies": cookie_audit["count"],
            "cookie_warnings": len(cookie_audit["warnings"]),
            "local_storage_keys": len(storage.get("localStorage", {})),
            "session_storage_keys": len(storage.get("sessionStorage", {})),
            "console_messages": len(console_logs),
            "js_exceptions": len(exceptions),
            "security_headers_score": sec_headers["score"],
        },
        "dom": dom_summary,
        "security": {
            "tls": tls_details,
            "headers": sec_headers,
        },
        "cookies": cookie_audit,
        "storage": storage,
        "network": {
            "by_resource_type": by_type,
            "api_calls": api_calls,
            "failed_requests": failed_requests,
            "requests": net_list,
        },
        "console": {
            "messages": console_logs,
            "exceptions": exceptions,
        },
        "performance": perf_metrics,
        "eval_result": eval_result,
        "screenshot": screenshot_path,
    }


def inspect_url_with_cdp(
    url: str,
    wait_ms: int = 2000,
    timeout: float = 30.0,
    eval_js: Optional[str] = None,
    screenshot_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Launch Headless Chromium, attach via CDP WebSocket, navigate to `url`, and collect all DevTools data."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError(f"CDP URL must start with http:// or https:// (got '{url}')")

    chromium = find_chromium_binary()
    if not chromium:
        raise RuntimeError(
            "Chromium is not installed inside this microVM. "
            "Install it with: apk add --no-cache chromium nss freetype harfbuzz ca-certificates ttf-freefont"
        )

    debug_port = pick_free_port()
    user_data_dir = tempfile.mkdtemp(prefix="strawberry-cdp-profile-")
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY")

    cmd = [
        chromium,
        "--headless=new",
        f"--remote-debugging-port={debug_port}",
        f"--user-data-dir={user_data_dir}",
        "--no-sandbox",
        "--disable-gpu",
        "--disable-dev-shm-usage",
        "--disable-software-rasterizer",
        "--disable-background-networking",
        "--no-first-run",
        "--window-size=1280,800",
        "about:blank",
    ]
    if proxy:
        cmd.append(f"--proxy-server={proxy}")

    t0 = time.monotonic()
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )

    client: Optional[CdpClient] = None
    try:
        ws_url, version_info = fetch_cdp_page_ws_url(debug_port, timeout=min(timeout, 20.0))
        browser_version = str(version_info.get("Browser", "Chromium"))

        client = CdpClient(ws_url, timeout=timeout)
        client.call("Page.enable")
        client.call("Network.enable")
        client.call("Runtime.enable")
        client.call("Performance.enable")

        # Navigate & wait for Page.loadEventFired + settle window for XHR/JS hydration
        client.call("Page.navigate", {"url": url})
        client.drain_events(duration_secs=min(timeout, 15.0), stop_on_event="Page.loadEventFired")
        if wait_ms > 0:
            client.drain_events(duration_secs=wait_ms / 1000.0)

        # Cookies across the entire browser context
        cookies_res = client.call("Network.getAllCookies")
        cookies = cookies_res.get("cookies", [])

        # Storage + rendered DOM summary via Runtime.evaluate
        dom_probe = client.call(
            "Runtime.evaluate",
            {
                "expression": """(() => {
                    const ls = {};
                    const ss = {};
                    try { for (let i = 0; i < localStorage.length; i++) { const k = localStorage.key(i); ls[k] = (localStorage.getItem(k) || '').slice(0, 200); } } catch (e) {}
                    try { for (let i = 0; i < sessionStorage.length; i++) { const k = sessionStorage.key(i); ss[k] = (sessionStorage.getItem(k) || '').slice(0, 200); } } catch (e) {}
                    const nav = performance.getEntriesByType('navigation')[0];
                    return {
                        storage: { localStorage: ls, sessionStorage: ss },
                        dom: {
                            title: document.title || '',
                            final_url: location.href,
                            elements: document.querySelectorAll('*').length,
                            links: document.querySelectorAll('a[href]').length,
                            scripts: document.querySelectorAll('script').length,
                            forms: document.querySelectorAll('form').length,
                            inputs: document.querySelectorAll('input,textarea,select').length,
                            images: document.querySelectorAll('img').length,
                            text_chars: (document.body && document.body.innerText ? document.body.innerText.length : 0),
                            nav_dom_content_loaded_ms: nav ? Math.round(nav.domContentLoadedEventEnd) : 0,
                            nav_load_ms: nav ? Math.round(nav.loadEventEnd) : 0
                        }
                    };
                })()""",
                "returnByValue": True,
            },
        )
        probe_val = dom_probe.get("result", {}).get("value", {}) or {}
        storage = probe_val.get("storage", {"localStorage": {}, "sessionStorage": {}})
        dom_summary = probe_val.get("dom", {})

        # Performance metrics
        perf_res = client.call("Performance.getMetrics")
        perf_metrics = {
            m["name"]: round(float(m["value"]), 4)
            for m in perf_res.get("metrics", [])
            if m.get("name") in (
                "Documents",
                "Nodes",
                "JSHeapUsedSize",
                "JSHeapTotalSize",
                "LayoutCount",
                "ScriptDuration",
                "TaskDuration",
            )
        }

        # Optional custom JavaScript evaluation
        eval_result = None
        if eval_js:
            ev_res = client.call(
                "Runtime.evaluate",
                {
                    "expression": eval_js,
                    "awaitPromise": True,
                    "returnByValue": True,
                },
            )
            eval_result = ev_res.get("result", {}).get("value", ev_res.get("result"))

        # Optional PNG screenshot capture
        saved_shot = None
        if screenshot_path:
            shot_res = client.call("Page.captureScreenshot", {"format": "png"})
            b64_data = shot_res.get("data", "")
            if b64_data:
                parent = os.path.dirname(os.path.abspath(screenshot_path))
                if parent:
                    os.makedirs(parent, exist_ok=True)
                with open(screenshot_path, "wb") as f:
                    f.write(base64.b64decode(b64_data))
                saved_shot = screenshot_path

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return aggregate_cdp_events(
            url=url,
            browser_version=browser_version,
            events=client.events,
            cookies=cookies,
            storage=storage,
            dom_summary=dom_summary,
            perf_metrics=perf_metrics,
            eval_result=eval_result,
            screenshot_path=saved_shot,
            elapsed_ms=elapsed_ms,
        )
    finally:
        if client is not None:
            client.close()
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        shutil.rmtree(user_data_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Report Renderers (Terminal + Markdown + JSON)
# ---------------------------------------------------------------------------


def render_cdp_terminal_summary(report: Dict[str, Any]) -> str:
    s = report["summary"]
    dom = report["dom"]
    sec = report["security"]
    tls = sec.get("tls", {})
    lines = [
        f"STRAWBERRY CDP DEVTOOLS INSPECTOR — {report['target_url']}",
        f"Browser: {report['browser']} | Elapsed: {report['elapsed_ms']}ms",
        f"Title  : {dom.get('title', '(untitled)')}",
        "",
        f"Network : {s['total_requests']} requests ({s['total_transfer_bytes']} bytes) | XHR/Fetch: {s['api_xhr_fetch_calls']} | Failed: {s['failed_requests']}",
        f"Cookies : {s['cookies']} cookie(s) ({s['cookie_warnings']} security warnings) | Storage: local={s['local_storage_keys']}, session={s['session_storage_keys']}",
        f"Console : {s['console_messages']} log(s) | JS Exceptions: {s['js_exceptions']}",
        f"Security: Headers {s['security_headers_score']}" + (f" | TLS: {tls.get('protocol', '')} ({tls.get('issuer', '')})" if tls else ""),
        f"DOM/Perf: {dom.get('elements', 0)} elements, {dom.get('links', 0)} links, {dom.get('scripts', 0)} scripts | JS Heap: {int(report['performance'].get('JSHeapUsedSize', 0) / 1024)} KiB",
    ]

    # Top network requests preview
    reqs = report["network"]["requests"]
    if reqs:
        lines.append("")
        lines.append("Network Waterfall (top 15):")
        for r in reqs[:15]:
            st = r.get("status") if r.get("status") is not None else "ERR"
            lines.append(
                f"  [{st}] {r['method']:<4} {r['resourceType']:<10} {r['encodedBytes']:>8} B  {r['latency_ms']:>4}ms  {r['url']}"
            )
        if len(reqs) > 15:
            lines.append(f"  ... (+{len(reqs) - 15} more requests in cdp_report.json)")

    if report["cookies"]["cookies"]:
        lines.append("")
        lines.append("Cookies:")
        for c in report["cookies"]["cookies"]:
            flags = f"HttpOnly={c['httpOnly']} Secure={c['secure']} SameSite={c['sameSite']}"
            lines.append(f"  • {c['name']} ({c['domain']}{c['path']}) — {flags}")

    if sec["headers"]["missing"]:
        lines.append("")
        lines.append("Missing Security Headers: " + ", ".join(sec["headers"]["missing"]))

    if report["console"]["exceptions"]:
        lines.append("")
        lines.append("JS Exceptions:")
        for ex in report["console"]["exceptions"]:
            lines.append(f"  ✗ {ex['text']}: {ex['description']}")

    if report.get("eval_result") is not None:
        lines.append("")
        lines.append(f"JS Eval Result: {json.dumps(report['eval_result'])}")

    if report.get("screenshot"):
        lines.append(f"Screenshot Saved: {report['screenshot']}")

    return "\n".join(lines) + "\n"


def render_cdp_markdown(report: Dict[str, Any]) -> str:
    s = report["summary"]
    dom = report["dom"]
    sec = report["security"]
    out = [
        f"# Strawberry CDP DevTools Audit: `{report['target_url']}`",
        "",
        f"- **Browser:** `{report['browser']}`",
        f"- **Inspected At (UTC):** {report['inspected_at_utc']}",
        f"- **Page Title:** {dom.get('title', '')}",
        f"- **Network:** `{s['total_requests']}` requests (`{s['total_transfer_bytes']}` bytes), `{s['api_xhr_fetch_calls']}` XHR/Fetch, `{s['failed_requests']}` failed",
        f"- **Cookies:** `{s['cookies']}` (`{s['cookie_warnings']}` warnings)",
        f"- **Storage:** `localStorage`={s['local_storage_keys']} keys, `sessionStorage`={s['session_storage_keys']} keys",
        f"- **Console / Exceptions:** `{s['console_messages']}` messages, `{s['js_exceptions']}` exceptions",
        f"- **Security Headers Score:** `{s['security_headers_score']}`",
        "",
        "## Network Requests",
        "",
        "| Status | Method | Type | Protocol | Size (B) | Latency | URL |",
        "| :---: | :---: | :--- | :---: | :---: | :---: | :--- |",
    ]
    for r in report["network"]["requests"]:
        st = r.get("status") if r.get("status") is not None else "ERR"
        out.append(
            f"| {st} | {r['method']} | {r['resourceType']} | {r.get('protocol', '')} | {r['encodedBytes']} | {r['latency_ms']}ms | `{r['url']}` |"
        )

    out.extend(["", "## Security Headers & TLS", ""])
    if sec.get("tls"):
        out.append(
            f"- **TLS:** `{sec['tls'].get('protocol', '')}` / `{sec['tls'].get('cipher', '')}` — Issuer: `{sec['tls'].get('issuer', '')}`"
        )
    for k, v in sec["headers"]["present"].items():
        out.append(f"- **Present `{k}`:** `{v}`")
    for k in sec["headers"]["missing"]:
        out.append(f"- **Missing `{k}`**")

    out.extend(["", "## Cookies", ""])
    if not report["cookies"]["cookies"]:
        out.append("_No cookies set._")
    else:
        out.append("| Name | Domain | HttpOnly | Secure | SameSite | Issues |")
        out.append("| :--- | :--- | :---: | :---: | :---: | :--- |")
        for c in report["cookies"]["cookies"]:
            out.append(
                f"| `{c['name']}` | `{c['domain']}` | {c['httpOnly']} | {c['secure']} | {c['sameSite']} | {', '.join(c['issues']) or 'OK'} |"
            )

    out.extend(["", "## Storage (`localStorage` / `sessionStorage`)", ""])
    out.append("```json")
    out.append(json.dumps(report["storage"], indent=2))
    out.append("```")

    out.extend(["", "## Console & Exceptions", ""])
    if not report["console"]["messages"] and not report["console"]["exceptions"]:
        out.append("_No console output or runtime exceptions._")
    else:
        for m in report["console"]["messages"]:
            out.append(f"- `[{m['level']}]` {m['text']}")
        for ex in report["console"]["exceptions"]:
            out.append(f"- **[EXCEPTION]** {ex['text']} — {ex['description']}")

    out.extend(["", "## Performance Metrics", "", "```json", json.dumps(report["performance"], indent=2), "```", ""])
    return "\n".join(out)


def write_cdp_artifacts(report: Dict[str, Any], out_dir: str) -> Dict[str, str]:
    os.makedirs(out_dir, exist_ok=True)
    json_path = os.path.join(out_dir, "cdp_report.json")
    md_path = os.path.join(out_dir, "cdp_report.md")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
        f.write("\n")
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(render_cdp_markdown(report))
    return {"json": json_path, "markdown": md_path}
