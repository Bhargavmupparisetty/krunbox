import os
import tempfile
import unittest

from strawberry.tools.cdp import (
    aggregate_cdp_events,
    audit_cookies,
    audit_security_headers,
    decode_ws_frame_from_bytes,
    encode_ws_frame,
    render_cdp_markdown,
    render_cdp_terminal_summary,
    write_cdp_artifacts,
)


class TestStrawberryCdp(unittest.TestCase):
    def test_websocket_frame_roundtrip_small_and_medium(self):
        for payload in (b'{"id":1,"method":"Page.enable"}', b"x" * 2048):
            encoded = encode_ws_frame(payload, opcode=0x1, mask=True)
            decoded = decode_ws_frame_from_bytes(encoded)
            self.assertIsNotNone(decoded)
            fin, opcode, data, consumed = decoded
            self.assertTrue(fin)
            self.assertEqual(opcode, 0x1)
            self.assertEqual(data, payload)
            self.assertEqual(consumed, len(encoded))

    def test_security_headers_and_cookie_audits(self):
        hdrs = audit_security_headers(
            {
                "Strict-Transport-Security": "max-age=63072000",
                "X-Content-Type-Options": "nosniff",
            }
        )
        self.assertEqual(hdrs["score"], "2/6")
        self.assertIn("content-security-policy", hdrs["missing"])

        ck = audit_cookies(
            [
                {
                    "name": "session_id",
                    "domain": "app.test",
                    "path": "/",
                    "httpOnly": False,
                    "secure": True,
                    "sameSite": "Lax",
                    "size": 32,
                }
            ]
        )
        self.assertEqual(ck["count"], 1)
        self.assertEqual(len(ck["warnings"]), 1)
        self.assertIn("missing HttpOnly", ck["warnings"][0])

    def test_aggregate_cdp_events_and_render_reports(self):
        events = [
            {
                "method": "Network.requestWillBeSent",
                "params": {
                    "requestId": "1",
                    "type": "Document",
                    "timestamp": 10.0,
                    "request": {"url": "https://app.test/", "method": "GET", "headers": {}},
                },
            },
            {
                "method": "Network.responseReceived",
                "params": {
                    "requestId": "1",
                    "type": "Document",
                    "timestamp": 10.12,
                    "response": {
                        "url": "https://app.test/",
                        "status": 200,
                        "mimeType": "text/html",
                        "protocol": "h2",
                        "headers": {"Strict-Transport-Security": "max-age=31536000"},
                        "securityDetails": {"protocol": "TLS 1.3", "cipher": "AES_128_GCM", "issuer": "Let's Encrypt"},
                    },
                },
            },
            {
                "method": "Network.loadingFinished",
                "params": {"requestId": "1", "encodedDataLength": 4200},
            },
            {
                "method": "Network.requestWillBeSent",
                "params": {
                    "requestId": "2",
                    "type": "Fetch",
                    "timestamp": 10.2,
                    "request": {"url": "https://app.test/api/books", "method": "GET", "headers": {}},
                },
            },
            {
                "method": "Network.responseReceived",
                "params": {
                    "requestId": "2",
                    "type": "Fetch",
                    "timestamp": 10.25,
                    "response": {
                        "url": "https://app.test/api/books",
                        "status": 200,
                        "mimeType": "application/json",
                        "protocol": "h2",
                        "headers": {},
                    },
                },
            },
            {
                "method": "Runtime.consoleAPICalled",
                "params": {"type": "log", "args": [{"value": "app hydrated"}]},
            },
        ]

        report = aggregate_cdp_events(
            url="https://app.test/",
            browser_version="HeadlessChrome/134",
            events=events,
            cookies=[],
            storage={"localStorage": {"theme": "dark"}, "sessionStorage": {}},
            dom_summary={"title": "Test App", "elements": 84, "links": 6, "scripts": 2},
            perf_metrics={"JSHeapUsedSize": 2048000.0},
            elapsed_ms=250,
        )
        self.assertEqual(report["summary"]["total_requests"], 2)
        self.assertEqual(report["summary"]["api_xhr_fetch_calls"], 1)
        self.assertEqual(report["summary"]["local_storage_keys"], 1)
        self.assertEqual(report["summary"]["console_messages"], 1)
        self.assertEqual(report["security"]["tls"]["protocol"], "TLS 1.3")

        summary_txt = render_cdp_terminal_summary(report)
        self.assertIn("STRAWBERRY CDP DEVTOOLS INSPECTOR", summary_txt)
        md = render_cdp_markdown(report)
        self.assertIn("## Network Requests", md)

        with tempfile.TemporaryDirectory() as td:
            paths = write_cdp_artifacts(report, td)
            self.assertTrue(os.path.isfile(paths["json"]))
            self.assertTrue(os.path.isfile(paths["markdown"]))


if __name__ == "__main__":
    unittest.main()
