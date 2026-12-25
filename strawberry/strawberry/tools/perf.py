"""strawberry.tools.perf — Core Web Vitals & Browser Performance Auditor via Headless Chromium CDP.

Injects PerformanceObserver hooks prior to navigation to measure real TTFB, FCP, LCP, CLS,
DOM size, JS heap, render-blocking scripts, uncompressed text responses, cache headers, and
heavy assets.
"""

from __future__ import annotations

import os
import subprocess
import tempfile
import time
import urllib.parse
from typing import Any, Dict, List, Optional

from strawberry.tools.cdp import (
    CdpClient,
    fetch_cdp_page_ws_url,
    find_chromium_binary,
    pick_free_port,
)
from strawberry.tools.common import Finding, extract_host_and_url, normalize_headers, utc_now

VITALS_INIT_SCRIPT = """(() => {
    window.__stbrryPerf = { lcp: 0, cls: 0, clsEntries: 0 };
    try {
        new PerformanceObserver((list) => {
            const entries = list.getEntries();
            if (entries.length) {
                window.__stbrryPerf.lcp = Math.round(entries[entries.length - 1].startTime);
            }
        }).observe({ type: 'largest-contentful-paint', buffered: true });
    } catch (e) {}
    try {
        new PerformanceObserver((list) => {
            for (const entry of list.getEntries()) {
                if (!entry.hadRecentInput) {
                    window.__stbrryPerf.cls += entry.value;
                    window.__stbrryPerf.clsEntries += 1;
                }
            }
        }).observe({ type: 'layout-shift', buffered: true });
    } catch (e) {}
})();"""

VITALS_COLLECT_SCRIPT = """(() => {
    const nav = performance.getEntriesByType('navigation')[0];
    const paints = performance.getEntriesByType('paint') || [];
    const fcpEntry = paints.find((p) => p.name === 'first-contentful-paint');
    const fpEntry = paints.find((p) => p.name === 'first-paint');
    const blockingScripts = Array.from(document.querySelectorAll('head script[src]')).filter(
        (s) => !s.async && !s.defer && (s.type || '').toLowerCase() !== 'module'
    ).map((s) => s.getAttribute('src'));
    const unoptimizedImgs = Array.from(document.querySelectorAll('img')).filter(
        (img) => !img.getAttribute('width') || !img.getAttribute('height')
    ).length;
    const obs = window.__stbrryPerf || { lcp: 0, cls: 0, clsEntries: 0 };
    return {
        ttfb_ms: nav ? Math.max(0, Math.round(nav.responseStart - nav.requestStart)) : 0,
        fp_ms: fpEntry ? Math.round(fpEntry.startTime) : 0,
        fcp_ms: fcpEntry ? Math.round(fcpEntry.startTime) : 0,
        lcp_ms: obs.lcp || (fcpEntry ? Math.round(fcpEntry.startTime) : 0),
        cls: Math.round((obs.cls || 0) * 10000) / 10000,
        dom_content_loaded_ms: nav ? Math.round(nav.domContentLoadedEventEnd) : 0,
        load_ms: nav ? Math.round(nav.loadEventEnd) : 0,
        dom_nodes: document.querySelectorAll('*').length,
        blocking_scripts: blockingScripts,
        imgs_missing_dimensions: unoptimizedImgs,
    };
})()"""

COMPRESSIBLE_MIME_HINTS = (
    "text/html",
    "text/css",
    "javascript",
    "application/json",
    "image/svg+xml",
)


def _rate_vital(val: float, good: float, poor: float) -> str:
    if val <= good:
        return "good"
    if val <= poor:
        return "needs-improvement"
    return "poor"


def analyze_perf_snapshot(
    url: str,
    browser_version: str,
    vitals: Dict[str, Any],
    cdp_metrics: Dict[str, float],
    resources: List[Dict[str, Any]],
    elapsed_ms: int = 0,
) -> Dict[str, Any]:
    """Analyze collected CDP performance metrics and network responses into findings & score."""
    findings: List[Finding] = []
    score = 100

    ttfb = int(vitals.get("ttfb_ms", 0))
    fcp = int(vitals.get("fcp_ms", 0))
    lcp = int(vitals.get("lcp_ms", 0))
    cls = float(vitals.get("cls", 0.0))
    dom_nodes = int(vitals.get("dom_nodes", 0))
    blocking_scripts = list(vitals.get("blocking_scripts") or [])
    imgs_missing_dims = int(vitals.get("imgs_missing_dimensions", 0))

    total_bytes = sum(int(r.get("encodedBytes", 0)) for r in resources)
    js_heap_mb = round(cdp_metrics.get("JSHeapUsedSize", 0.0) / (1024 * 1024), 2)

    ratings = {
        "ttfb": _rate_vital(ttfb, 800, 1800),
        "fcp": _rate_vital(fcp, 1800, 3000),
        "lcp": _rate_vital(lcp, 2500, 4000),
        "cls": _rate_vital(cls, 0.1, 0.25),
    }

    if ratings["ttfb"] != "good":
        sev = "high" if ratings["ttfb"] == "poor" else "medium"
        score -= 15 if sev == "high" else 8
        findings.append(
            Finding(
                severity=sev,
                tool="perf",
                title=f"Slow Time to First Byte (TTFB={ttfb}ms)",
                detail=f"Initial server response took {ttfb}ms (target <= 800ms).",
                patch="Enable CDN edge caching, optimize backend queries, or pre-render static routes.",
            )
        )

    if ratings["lcp"] != "good":
        sev = "high" if ratings["lcp"] == "poor" else "medium"
        score -= 20 if sev == "high" else 10
        findings.append(
            Finding(
                severity=sev,
                tool="perf",
                title=f"Slow Largest Contentful Paint (LCP={lcp}ms)",
                detail=f"LCP measured {lcp}ms (target <= 2500ms).",
                patch="Preload hero images/fonts (`<link rel='preload'>`), inline critical CSS, and defer non-critical JS.",
            )
        )

    if ratings["cls"] != "good":
        sev = "high" if ratings["cls"] == "poor" else "medium"
        score -= 15 if sev == "high" else 8
        findings.append(
            Finding(
                severity=sev,
                tool="perf",
                title=f"Cumulative Layout Shift detected (CLS={cls})",
                detail=f"Layout shifted during load (CLS={cls}, target <= 0.1).",
                patch="Set explicit `width`/`height` on images/embeds and use `font-display: swap` with size-adjusted fallbacks.",
            )
        )

    if blocking_scripts:
        score -= min(15, 5 * len(blocking_scripts))
        findings.append(
            Finding(
                severity="medium",
                tool="perf",
                title=f"{len(blocking_scripts)} render-blocking `<head>` script(s)",
                detail=f"Synchronous scripts in `<head>`: {', '.join(blocking_scripts[:5])}",
                patch="Add `defer` or `async` (or `type='module'`) to non-critical `<head>` scripts.",
            )
        )

    if dom_nodes > 1500:
        score -= 10
        findings.append(
            Finding(
                severity="medium",
                tool="perf",
                title=f"Large DOM tree ({dom_nodes} nodes)",
                detail=f"Document has {dom_nodes} DOM nodes (recommended <= 1500).",
                patch="Virtualize long lists and prune unused wrapper elements to reduce layout/style recalculation cost.",
            )
        )

    if imgs_missing_dims > 0:
        score -= 4
        findings.append(
            Finding(
                severity="low",
                tool="perf",
                title=f"{imgs_missing_dims} `<img>` tag(s) missing explicit width/height",
                detail="Images without intrinsic dimensions can trigger layout shifts as they decode.",
                patch="Add explicit `width` and `height` attributes (or CSS `aspect-ratio`) to all `<img>` elements.",
            )
        )

    uncompressed: List[str] = []
    heavy_assets: List[Dict[str, Any]] = []
    uncached_static: List[str] = []

    for r in resources:
        r_url = str(r.get("url", ""))
        hdrs = normalize_headers(r.get("responseHeaders") or {})
        mime = str(r.get("mimeType") or hdrs.get("content-type", "")).lower()
        size = int(r.get("encodedBytes", 0))
        enc = hdrs.get("content-encoding", "").lower()
        cc = hdrs.get("cache-control", "").lower()
        rtype = str(r.get("resourceType", ""))

        if size >= 2048 and any(h in mime for h in COMPRESSIBLE_MIME_HINTS) and not any(
            c in enc for c in ("br", "gzip", "zstd", "deflate")
        ):
            uncompressed.append(r_url)

        if size >= 250 * 1024:
            heavy_assets.append({"url": r_url, "bytes": size, "type": rtype})

        if rtype in ("Script", "Stylesheet", "Image", "Font") and "max-age" not in cc and "immutable" not in cc:
            uncached_static.append(r_url)

    if uncompressed:
        score -= 10
        findings.append(
            Finding(
                severity="medium",
                tool="perf",
                title=f"{len(uncompressed)} compressible text asset(s) served without Brotli/Gzip",
                detail=f"Example: {uncompressed[0]}",
                patch="Enable Brotli (`br`) or Gzip compression on your CDN/reverse proxy for HTML, CSS, JS, JSON, and SVG.",
            )
        )

    if heavy_assets:
        score -= 8
        top = sorted(heavy_assets, key=lambda x: -x["bytes"])[0]
        findings.append(
            Finding(
                severity="medium",
                tool="perf",
                title=f"{len(heavy_assets)} oversized asset(s) >= 250 KiB",
                detail=f"Largest: {top['url']} ({round(top['bytes'] / 1024, 1)} KiB).",
                patch="Code-split large JS bundles and convert large images to AVIF/WebP with responsive `srcset`.",
            )
        )

    if uncached_static:
        score -= 5
        findings.append(
            Finding(
                severity="low",
                tool="perf",
                title=f"{len(uncached_static)} static asset(s) missing long-lived Cache-Control",
                detail=f"Example: {uncached_static[0]}",
                patch="Serve fingerprinted JS/CSS/fonts/images with `Cache-Control: public, max-age=31536000, immutable`.",
            )
        )

    score = max(0, min(100, score))

    return {
        "tool": "strawberry.perf",
        "version": "0.1.0",
        "checked_at_utc": utc_now(),
        "target_url": url,
        "browser": browser_version,
        "elapsed_ms": elapsed_ms,
        "score": score,
        "vitals": {
            "ttfb_ms": ttfb,
            "fp_ms": int(vitals.get("fp_ms", 0)),
            "fcp_ms": fcp,
            "lcp_ms": lcp,
            "cls": cls,
            "dom_content_loaded_ms": int(vitals.get("dom_content_loaded_ms", 0)),
            "load_ms": int(vitals.get("load_ms", 0)),
            "ratings": ratings,
        },
        "resources": {
            "total_requests": len(resources),
            "total_transfer_bytes": total_bytes,
            "dom_nodes": dom_nodes,
            "js_heap_mb": js_heap_mb,
            "blocking_scripts": blocking_scripts,
            "uncompressed_count": len(uncompressed),
            "heavy_assets_count": len(heavy_assets),
            "uncached_static_count": len(uncached_static),
        },
        "findings": [f.to_dict() for f in findings],
    }


def run_perf_audit(target: str, wait_ms: int = 1500, timeout: float = 30.0) -> Dict[str, Any]:
    """Run a live Headless Chromium CDP performance & Core Web Vitals audit."""
    _, url = extract_host_and_url(target)
    chromium = find_chromium_binary()
    if not chromium:
        raise RuntimeError(
            "Chromium is not installed inside this microVM (use the `chromium-ready` snapshot)."
        )

    debug_port = pick_free_port()
    user_data_dir = tempfile.mkdtemp(prefix="strawberry-perf-profile-")
    proxy = (
        os.environ.get("HTTPS_PROXY")
        or os.environ.get("https_proxy")
        or os.environ.get("HTTP_PROXY")
        or os.environ.get("http_proxy")
    )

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
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    client: Optional[CdpClient] = None

    try:
        ws_url, version_info = fetch_cdp_page_ws_url(debug_port, timeout=min(timeout, 20.0))
        browser_version = str(version_info.get("Browser", "Chromium"))

        client = CdpClient(ws_url, timeout=timeout)
        client.call("Page.enable")
        client.call("Network.enable")
        client.call("Runtime.enable")
        client.call("Performance.enable")
        client.call("Page.addScriptToEvaluateOnNewDocument", {"source": VITALS_INIT_SCRIPT})

        client.call("Page.navigate", {"url": url})
        client.drain_events(duration_secs=min(timeout, 15.0), stop_on_event="Page.loadEventFired")
        if wait_ms > 0:
            client.drain_events(duration_secs=wait_ms / 1000.0)

        eval_res = client.call(
            "Runtime.evaluate", {"expression": VITALS_COLLECT_SCRIPT, "returnByValue": True}
        )
        vitals = eval_res.get("result", {}).get("value", {}) or {}

        perf_res = client.call("Performance.getMetrics")
        cdp_metrics = {
            m["name"]: float(m["value"])
            for m in perf_res.get("metrics", [])
            if "name" in m and "value" in m
        }

        # Collect network responses & transfer sizes from CDP events
        by_id: Dict[str, Dict[str, Any]] = {}
        for ev in client.events:
            method = ev.get("method", "")
            params = ev.get("params", {})
            rid = params.get("requestId", "")
            if method == "Network.responseReceived":
                resp = params.get("response", {})
                rec = by_id.setdefault(rid, {})
                rec["url"] = resp.get("url", "")
                rec["resourceType"] = params.get("type", "Other")
                rec["mimeType"] = resp.get("mimeType", "")
                rec["responseHeaders"] = resp.get("headers", {})
                rec["encodedBytes"] = max(rec.get("encodedBytes", 0), int(resp.get("encodedDataLength", 0)))
            elif method == "Network.loadingFinished" and rid in by_id:
                by_id[rid]["encodedBytes"] = max(
                    by_id[rid].get("encodedBytes", 0), int(params.get("encodedDataLength", 0))
                )

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return analyze_perf_snapshot(
            url=url,
            browser_version=browser_version,
            vitals=vitals,
            cdp_metrics=cdp_metrics,
            resources=list(by_id.values()),
            elapsed_ms=elapsed_ms,
        )
    finally:
        if client is not None:
            client.close()
        try:
            proc.terminate()
            proc.wait(timeout=4)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        try:
            import shutil

            shutil.rmtree(user_data_dir, ignore_errors=True)
        except Exception:
            pass


def render_perf_terminal(report: Dict[str, Any]) -> str:
    v = report["vitals"]
    r = report["resources"]
    lines = [
        f"STRAWBERRY PERF & CORE WEB VITALS — {report['target_url']} ({report['elapsed_ms']}ms)",
        f"Score: {report['score']}/100 | Browser: {report['browser']}",
        f"Vitals: TTFB={v['ttfb_ms']}ms ({v['ratings']['ttfb']}) | FCP={v['fcp_ms']}ms ({v['ratings']['fcp']}) | LCP={v['lcp_ms']}ms ({v['ratings']['lcp']}) | CLS={v['cls']} ({v['ratings']['cls']})",
        f"Budget: {r['total_requests']} reqs | {round(r['total_transfer_bytes']/1024, 1)} KiB | DOM={r['dom_nodes']} nodes | JS Heap={r['js_heap_mb']} MB | Blocking JS={len(r['blocking_scripts'])}",
    ]
    if report["findings"]:
        lines.append("")
        for f in report["findings"]:
            lines.append(f"  [{f['severity'].upper()}] {f['title']} — {f['detail']}")
    else:
        lines.append("  ✓ All Core Web Vitals and asset budgets are in the green.")
    return "\n".join(lines) + "\n"
