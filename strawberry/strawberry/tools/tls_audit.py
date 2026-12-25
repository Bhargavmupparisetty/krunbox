"""strawberry.tools.tls_audit — TLS certificate, protocol, cipher & HTTPS redirect auditor."""

from __future__ import annotations

import datetime
import os
import socket
import ssl
import time
import urllib.parse
from typing import Any, Dict, List

from strawberry.tools.common import Finding, extract_host_and_url, http_request, normalize_headers, utc_now


def _connect_tls_via_optional_proxy(host: str, port: int, timeout: float) -> ssl.SSLSocket:
    """Open a TCP socket to (host, port) directly or through HTTPS_PROXY CONNECT tunnel, then wrap TLS."""
    proxy = (
        os.environ.get("HTTPS_PROXY")
        or os.environ.get("https_proxy")
        or os.environ.get("HTTP_PROXY")
        or os.environ.get("http_proxy")
    )
    if proxy:
        p = urllib.parse.urlsplit(proxy)
        sock = socket.create_connection((p.hostname or "127.0.0.1", p.port or 8080), timeout=timeout)
        sock.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode("ascii"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                sock.close()
                raise ConnectionError("proxy closed during CONNECT")
            buf += chunk
        status_line = buf.split(b"\r\n", 1)[0].decode("latin-1")
        if " 200 " not in status_line:
            sock.close()
            raise ConnectionError(f"proxy CONNECT failed: {status_line}")
    else:
        sock = socket.create_connection((host, port), timeout=timeout)

    ctx = ssl.create_default_context()
    return ctx.wrap_socket(sock, server_hostname=host)


def run_tls_audit(target: str, timeout: float = 12.0) -> Dict[str, Any]:
    host, url = extract_host_and_url(target)
    t0 = time.monotonic()
    findings: List[Finding] = []
    tls_info: Dict[str, Any] = {}

    try:
        with _connect_tls_via_optional_proxy(host, 443, timeout) as ssock:
            proto = ssock.version() or "unknown"
            cipher = ssock.cipher() or ("unknown", "", 0)
            cert = ssock.getpeercert() or {}

            not_after = cert.get("notAfter", "")
            days_left = None
            if not_after:
                exp = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=datetime.timezone.utc
                )
                days_left = (exp - datetime.datetime.now(datetime.timezone.utc)).days

            issuer = dict(x[0] for x in cert.get("issuer", ())) if cert.get("issuer") else {}
            subject = dict(x[0] for x in cert.get("subject", ())) if cert.get("subject") else {}
            sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]

            tls_info = {
                "protocol": proto,
                "cipher": cipher[0],
                "bits": cipher[2],
                "subject_cn": subject.get("commonName", ""),
                "issuer_o": issuer.get("organizationName", ""),
                "issuer_cn": issuer.get("commonName", ""),
                "not_after": not_after,
                "days_until_expiry": days_left,
                "san_count": len(sans),
                "sans": sans[:15],
            }

            if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
                findings.append(
                    Finding(
                        severity="critical",
                        tool="tls-audit",
                        title=f"Deprecated TLS protocol negotiated ({proto})",
                        detail=f"{host} negotiated weak/deprecated protocol {proto}.",
                        patch="Disable TLS 1.0/1.1 on your reverse proxy/CDN and enforce TLS 1.2+ / TLS 1.3.",
                    )
                )
            if days_left is not None and days_left < 21:
                sev = "critical" if days_left < 7 else "high"
                findings.append(
                    Finding(
                        severity=sev,
                        tool="tls-audit",
                        title=f"TLS certificate expires in {days_left} day(s)",
                        detail=f"Certificate for {host} expires on {not_after}.",
                        patch="Renew the TLS certificate immediately and configure automated renewal (ACME/Let's Encrypt).",
                    )
                )
    except Exception as e:
        tls_info = {"error": str(e)}
        findings.append(
            Finding(
                severity="critical",
                tool="tls-audit",
                title="TLS handshake failed on port 443",
                detail=str(e),
                patch="Verify valid TLS certificate chain and port 443 listener configuration.",
            )
        )

    # Check HTTP -> HTTPS redirect & HSTS header
    http_res = http_request(f"http://{host}/", follow_redirects=False, timeout=timeout)
    http_hdrs = normalize_headers(http_res["headers"])
    redirects_to_https = (
        http_res["status"] in (301, 302, 307, 308)
        and http_hdrs.get("location", "").lower().startswith("https://")
    )
    if http_res["status"] == 200:
        findings.append(
            Finding(
                severity="high",
                tool="tls-audit",
                title="Plain HTTP serves content without redirecting to HTTPS",
                detail=f"http://{host}/ returned HTTP 200 instead of redirecting to HTTPS.",
                patch="Configure a 301/308 permanent redirect from `http://` to `https://`.",
            )
        )

    https_res = http_request(f"https://{host}/", timeout=timeout)
    https_hdrs = normalize_headers(https_res["headers"])
    hsts = https_hdrs.get("strict-transport-security", "")
    if not hsts:
        findings.append(
            Finding(
                severity="high",
                tool="tls-audit",
                title="Missing Strict-Transport-Security (HSTS) header",
                detail=f"https://{host}/ does not send Strict-Transport-Security.",
                patch="Add `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`.",
            )
        )

    return {
        "tool": "strawberry.tls-audit",
        "version": "0.1.0",
        "checked_at_utc": utc_now(),
        "target_url": url,
        "host": host,
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "tls": tls_info,
        "http_redirect_status": http_res["status"],
        "redirects_to_https": redirects_to_https,
        "hsts": hsts,
        "findings": [f.to_dict() for f in findings],
    }


def render_tls_terminal(report: Dict[str, Any]) -> str:
    t = report["tls"]
    lines = [
        f"STRAWBERRY TLS AUDIT — {report['host']} ({report['elapsed_ms']}ms)",
        f"Protocol: {t.get('protocol', 'ERR')} | Cipher: {t.get('cipher', '-')} ({t.get('bits', 0)} bits)",
        f"Issuer  : {t.get('issuer_o', '-')} ({t.get('issuer_cn', '-')}) | Expires: {t.get('not_after', '-')} ({t.get('days_until_expiry')} days left)",
        f"HTTPS   : HTTP->HTTPS Redirect={report['redirects_to_https']} (status {report['http_redirect_status']}) | HSTS={'SET' if report['hsts'] else 'MISSING'}",
    ]
    if report["findings"]:
        lines.append("")
        for f in report["findings"]:
            lines.append(f"  [{f['severity'].upper()}] {f['title']} — {f['detail']}")
    else:
        lines.append("  ✓ All TLS transport checks passed.")
    return "\n".join(lines) + "\n"
