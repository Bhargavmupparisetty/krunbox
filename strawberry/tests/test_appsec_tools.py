"""Unit tests for all defensive AppSec tools in the `strawberry` toolbox."""

from __future__ import annotations

import base64
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from strawberry.cli import build_parser
from strawberry.tools.api_schema import run_api_schema_audit
from strawberry.tools.auth_session import inspect_jwt_hygiene, run_auth_session_audit
from strawberry.tools.common import DASHBOARD_MARKER, emit_dashboard_update
from strawberry.tools.dep_audit import run_dep_audit
from strawberry.tools.dir_probe import run_dir_probe
from strawberry.tools.headers_cors import run_headers_cors_audit
from strawberry.tools.input_audit import run_input_audit
from strawberry.tools.nslookup import run_nslookup
from strawberry.tools.port_audit import run_port_audit
from strawberry.tools.rate_limit import run_rate_limit_audit
from strawberry.tools.report import aggregate_reports, render_security_report_markdown
from strawberry.tools.secrets_scan import run_secrets_scan, scan_text_for_secrets
from strawberry.tools.tech_fingerprint import run_tech_fingerprint


def _fake_resp(
    status: int = 200,
    headers: dict | None = None,
    body: str = "",
    set_cookies: list | None = None,
    url: str = "https://app.example.test/",
    error: str | None = None,
) -> dict:
    return {
        "ok": 200 <= status < 400,
        "status": status,
        "final_url": url,
        "headers": headers or {},
        "set_cookies": set_cookies or [],
        "body": body,
        "bytes": len(body.encode("utf-8")),
        "latency_ms": 12,
        "error": error,
    }


class AppSecToolsTest(unittest.TestCase):
    def test_nslookup_flags_missing_caa_spf_dmarc_and_dangling_cname(self) -> None:
        def fake_resolver(name: str, rtype: str) -> dict:
            if name == "app.example.test" and rtype == "A":
                return {"ok": True, "status_code": 0, "ad": False, "answers": [{"name": name, "type": 1, "ttl": 60, "data": "203.0.113.10"}]}
            if name == "app.example.test" and rtype == "MX":
                return {"ok": True, "status_code": 0, "ad": False, "answers": [{"name": name, "type": 15, "ttl": 300, "data": "10 mail.example.test."}]}
            if name == "app.example.test" and rtype == "CNAME":
                return {"ok": True, "status_code": 0, "ad": False, "answers": [{"name": name, "type": 5, "ttl": 60, "data": "stale-app.github.io."}]}
            if name == "stale-app.github.io" and rtype == "A":
                return {"ok": True, "status_code": 3, "ad": False, "answers": []}
            return {"ok": True, "status_code": 0, "ad": False, "answers": []}

        rep = run_nslookup("https://app.example.test", resolver=fake_resolver)
        titles = [f["title"] for f in rep["findings"]]
        self.assertIn("Missing CAA DNS record", titles)
        self.assertIn("Missing SPF record on mail-enabled domain", titles)
        self.assertIn("Missing DMARC policy", titles)
        self.assertIn("Potential dangling CNAME (subdomain takeover risk)", titles)
        self.assertEqual(rep["summary"]["a_records"], 1)

    def test_headers_cors_detects_missing_headers_unsafe_csp_and_reflected_cors(self) -> None:
        def fake_req(url: str, headers=None, **kwargs) -> dict:
            if headers and "Origin" in headers:
                return _fake_resp(
                    headers={
                        "Access-Control-Allow-Origin": headers["Origin"],
                        "Access-Control-Allow-Credentials": "true",
                    },
                    url=url,
                )
            return _fake_resp(
                headers={
                    "Content-Security-Policy": "default-src 'self' 'unsafe-inline'",
                    "Strict-Transport-Security": "max-age=63072000",
                },
                url=url,
            )

        rep = run_headers_cors_audit("https://app.example.test", requester=fake_req)
        self.assertEqual(rep["score"], "2/6")
        titles = {f["title"]: f["severity"] for f in rep["findings"]}
        self.assertEqual(titles["CORS reflects arbitrary Origin header"], "critical")
        self.assertIn("Permissive CSP directives (`unsafe-inline` / `unsafe-eval`)", titles)
        self.assertIn("Missing `x-frame-options` header", titles)

    def test_auth_session_checks_cookies_csrf_cache_and_jwt(self) -> None:
        html = '<form method="POST" action="/save"><input name="email"></form>'

        def fake_req(url: str, **kwargs) -> dict:
            return _fake_resp(
                headers={"Cache-Control": "public, max-age=60"},
                set_cookies=["sid=abc123; Path=/"],
                body=html,
                url=url,
            )

        hdr = base64.urlsafe_b64encode(json.dumps({"alg": "none"}).encode()).decode().rstrip("=")
        pay = base64.urlsafe_b64encode(json.dumps({"sub": "u1"}).encode()).decode().rstrip("=")
        weak_jwt = f"{hdr}.{pay}."

        rep = run_auth_session_audit("https://app.example.test", jwt_token=weak_jwt, requester=fake_req)
        titles = [f["title"] for f in rep["findings"]]
        self.assertTrue(any("Cookie `sid` missing security flags" in t for t in titles))
        self.assertTrue(any("POST form(s) without visible CSRF token" in t for t in titles))
        self.assertTrue(any("Cache-Control: no-store" in t for t in titles))
        self.assertTrue(any("alg: none" in t for t in titles))
        self.assertTrue(any("missing expiration (`exp`)" in t for t in titles))
        self.assertEqual(len(inspect_jwt_hygiene("not-a-jwt")), 1)

    def test_input_audit_detects_cleartext_form_canary_reflection_and_traceback(self) -> None:
        def fake_req(url: str, **kwargs) -> dict:
            if "stbrrycanary7391" in url:
                return _fake_resp(
                    headers={},
                    body="Search: stbrrycanary7391\nTraceback (most recent call last):\nValueError",
                    url=url,
                )
            return _fake_resp(
                body='<form action="http://insecure.test/login" method="POST"><input type="text" name="u"><input type="password" name="p"></form>',
                url=url,
            )

        rep = run_input_audit("https://app.example.test", requester=fake_req)
        self.assertTrue(rep["canary_reflected"])
        titles = [f["title"] for f in rep["findings"]]
        self.assertIn("Form submits over cleartext HTTP", titles)
        self.assertIn("Query parameter reflected without CSP protection", titles)
        self.assertIn("Verbose stack trace or backend error exposed", titles)

    def test_secrets_scan_flags_leaked_key_and_source_map(self) -> None:
        fake_key = "AKIA" + "1234567890ABCDEF"

        def fake_req(url: str, **kwargs) -> dict:
            if url.endswith("/app.js"):
                return _fake_resp(body=f"const k = '{fake_key}';\n//# sourceMappingURL=app.js.map", url=url)
            return _fake_resp(body='<html><script src="/app.js"></script></html>', url=url)

        rep = run_secrets_scan("https://app.example.test/", requester=fake_req)
        self.assertEqual(rep["assets_scanned"], 2)
        self.assertEqual(len(rep["source_maps_referenced"]), 1)
        self.assertTrue(any("AWS Access Key ID" in f["title"] for f in rep["findings"]))
        self.assertEqual(len(scan_text_for_secrets("clean.js", "console.log('ok')")), 0)

    def test_dir_probe_filters_spa_html_fallback_and_detects_real_exposure(self) -> None:
        def fake_req(url: str, **kwargs) -> dict:
            if url.endswith("/.git/HEAD"):
                return _fake_resp(status=200, headers={"Content-Type": "text/plain"}, body="ref: refs/heads/main\n", url=url)
            if url.endswith("/.env"):
                # Simulate SPA catch-all returning index.html with 200 OK (must NOT false-positive!)
                return _fake_resp(status=200, headers={"Content-Type": "text/html"}, body="<!doctype html><html><body>SPA</body></html>", url=url)
            return _fake_resp(status=404, body="Not found", url=url)

        rep = run_dir_probe("https://app.example.test", requester=fake_req)
        titles = [f["title"] for f in rep["findings"]]
        self.assertIn("Exposed `/.git/HEAD` (git_repo)", titles)
        self.assertFalse(any("/.env" in t for t in titles))
        self.assertIn("Missing `/.well-known/security.txt` (RFC 9116)", titles)

    def test_dep_audit_checks_manifests_legacy_js_and_sri(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "package.json"), "w", encoding="utf-8") as f:
                json.dump({"dependencies": {"react": "latest", "next": "15.0.0"}}, f)
            with open(os.path.join(tmp, "requirements.txt"), "w", encoding="utf-8") as f:
                f.write("requests\nurllib3==2.2.0\n")

            def fake_req(url: str, **kwargs) -> dict:
                return _fake_resp(
                    body='<script src="https://cdn.example.net/jquery-2.2.4.min.js"></script>',
                    url=url,
                )

            rep = run_dep_audit("https://app.example.test", workspace_dir=tmp, requester=fake_req)
            titles = [f["title"] for f in rep["findings"]]
            self.assertEqual(rep["dependencies_counted"], 4)
            self.assertEqual(rep["external_scripts_missing_sri"], 1)
            self.assertTrue(any("Unpinned npm" in t for t in titles))
            self.assertTrue(any("Unpinned Python" in t for t in titles))
            self.assertTrue(any("Legacy jQuery" in t for t in titles))
            self.assertTrue(any("Subresource Integrity" in t for t in titles))

    def test_rate_limit_api_schema_tech_fingerprint_and_port_audit(self) -> None:
        # rate-limit
        def rl_req(url: str, method: str = "GET", **kwargs) -> dict:
            if method == "OPTIONS":
                return _fake_resp(status=200, headers={"Allow": "GET, POST, TRACE"}, url=url)
            return _fake_resp(status=200, headers={}, url=url)

        rl = run_rate_limit_audit("https://app.example.test", requester=rl_req)
        self.assertTrue(any("TRACE" in f["title"] for f in rl["findings"]))

        # api-schema
        def api_req(url: str, method: str = "GET", **kwargs) -> dict:
            if url.endswith("/openapi.json"):
                return _fake_resp(status=200, body='{"openapi":"3.1.0","paths":{}}', url=url)
            if url == "https://app.example.test/graphql" and method == "POST":
                return _fake_resp(status=200, body='{"data":{"__schema":{"queryType":{"name":"Query"}}}}', url=url)
            return _fake_resp(status=404, url=url)

        api = run_api_schema_audit("https://app.example.test", requester=api_req)
        self.assertEqual(api["exposed_openapi_specs"], ["/openapi.json"])
        self.assertEqual(api["graphql_introspection_enabled"], ["/graphql"])

        # tech-fingerprint
        def tf_req(url: str, **kwargs) -> dict:
            return _fake_resp(
                headers={"Server": "nginx/1.24.0", "X-Powered-By": "Next.js", "X-Vercel-Id": "bom1::abc"},
                body='<meta name="generator" content="WordPress 6.5">',
                url=url,
            )

        tf = run_tech_fingerprint("https://app.example.test", requester=tf_req)
        self.assertIn("Vercel Edge", tf["cdn_platform"])
        self.assertEqual(len(tf["findings"]), 3)

        # port-audit
        def pa_req(url: str, **kwargs) -> dict:
            if url.startswith("http://"):
                return _fake_resp(status=200, url=url)
            return _fake_resp(status=200, url=url)

        pa = run_port_audit("https://app.example.test", requester=pa_req)
        self.assertTrue(any("Cleartext HTTP" in f["title"] for f in pa["findings"]))

    def test_report_aggregation_dashboard_marker_and_cli_parser(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "headers_cors.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "tool": "strawberry.headers-cors",
                        "target_url": "https://app.example.test",
                        "findings": [
                            {"severity": "high", "tool": "headers-cors", "title": "Missing CSP", "detail": "d", "patch": "Add CSP"}
                        ],
                    },
                    f,
                )
            with open(os.path.join(tmp, "security_report.json"), "w", encoding="utf-8") as f:
                json.dump({"tool": "strawberry.report", "findings": [{"severity": "critical", "tool": "x", "title": "ignored"}]}, f)

            agg = aggregate_reports(tmp)
            self.assertEqual(agg["total_findings"], 1)
            self.assertEqual(agg["severity_counts"]["high"], 1)
            self.assertEqual(agg["severity_counts"]["critical"], 0)
            md = render_security_report_markdown(agg)
            self.assertIn("vercel.json", md)

        buf = io.StringIO()
        with redirect_stdout(buf):
            emit_dashboard_update("nslookup", "https://app.example.test", "A=2", [])
        line = buf.getvalue().strip()
        self.assertTrue(line.startswith(DASHBOARD_MARKER))
        parsed = json.loads(line[len(DASHBOARD_MARKER) :])
        self.assertEqual(parsed["tool"], "nslookup")

        parser = build_parser()
        args = parser.parse_args(["audit", "https://app.example.test", "--with-cdp", "--max-pages", "5"])
        self.assertEqual(args.tool, "audit")
        self.assertTrue(args.with_cdp)
        self.assertEqual(args.max_pages, 5)


if __name__ == "__main__":
    unittest.main()
