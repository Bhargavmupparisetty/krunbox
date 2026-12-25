"""Unit tests for `strawberry perf`, `strawberry osv-scan`, and `strawberry sast`."""

from __future__ import annotations

import json
import os
import tempfile
import unittest

from strawberry.cli import build_parser
from strawberry.tools.osv_scan import discover_packages, run_osv_scan
from strawberry.tools.perf import analyze_perf_snapshot, render_perf_terminal
from strawberry.tools.sast import render_sast_terminal, run_sast_scan


class PowerToolsTest(unittest.TestCase):
    def test_perf_snapshot_flags_poor_vitals_blocking_scripts_and_uncompressed_assets(self) -> None:
        vitals = {
            "ttfb_ms": 1950,
            "fp_ms": 1400,
            "fcp_ms": 2100,
            "lcp_ms": 4200,
            "cls": 0.31,
            "dom_content_loaded_ms": 2300,
            "load_ms": 4500,
            "dom_nodes": 1800,
            "blocking_scripts": ["/vendor.js"],
            "imgs_missing_dimensions": 3,
        }
        resources = [
            {
                "url": "https://app.example.test/bundle.js",
                "resourceType": "Script",
                "mimeType": "application/javascript",
                "encodedBytes": 310 * 1024,
                "responseHeaders": {"Content-Type": "application/javascript"},
            }
        ]
        rep = analyze_perf_snapshot(
            url="https://app.example.test",
            browser_version="Chrome/159",
            vitals=vitals,
            cdp_metrics={"JSHeapUsedSize": 18 * 1024 * 1024},
            resources=resources,
            elapsed_ms=1100,
        )
        self.assertLess(rep["score"], 50)
        self.assertEqual(rep["vitals"]["ratings"]["lcp"], "poor")
        self.assertEqual(rep["vitals"]["ratings"]["cls"], "poor")
        titles = [f["title"] for f in rep["findings"]]
        self.assertTrue(any("TTFB" in t for t in titles))
        self.assertTrue(any("LCP" in t for t in titles))
        self.assertTrue(any("CLS" in t for t in titles))
        self.assertTrue(any("render-blocking" in t for t in titles))
        self.assertTrue(any("without Brotli/Gzip" in t for t in titles))
        self.assertTrue(any("oversized asset" in t for t in titles))
        self.assertIn("STRAWBERRY PERF", render_perf_terminal(rep))

    def test_osv_scan_discovers_multi_ecosystem_manifests_and_maps_cves(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "package-lock.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "lockfileVersion": 3,
                        "packages": {
                            "": {"name": "demo"},
                            "node_modules/lodash": {"version": "4.17.15"},
                        },
                    },
                    f,
                )
            with open(os.path.join(tmp, "Cargo.lock"), "w", encoding="utf-8") as f:
                f.write(
                    '[[package]]\nname = "serde"\nversion = "1.0.200"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n'
                )
            with open(os.path.join(tmp, "requirements.txt"), "w", encoding="utf-8") as f:
                f.write("requests==2.25.0\n# comment\n")
            with open(os.path.join(tmp, "go.mod"), "w", encoding="utf-8") as f:
                f.write("module example.com/app\nrequire golang.org/x/net v0.17.0\n")

            pkgs, manifests = discover_packages(tmp)
            ecos = {p["ecosystem"] for p in pkgs}
            self.assertEqual(ecos, {"npm", "crates.io", "PyPI", "Go"})
            self.assertEqual(len(manifests), 4)

            def fake_requester(url: str, method: str = "GET", body=None, **kwargs) -> dict:
                if url.endswith("/querybatch") and method == "POST":
                    req_data = json.loads(body.decode("utf-8"))
                    results = []
                    for q in req_data["queries"]:
                        if q["package"]["name"] == "lodash":
                            results.append({"vulns": [{"id": "GHSA-jf85-cpcp-j695"}]})
                        else:
                            results.append({})
                    return {"ok": True, "status": 200, "body": json.dumps({"results": results}), "headers": {}}
                if url.endswith("/GHSA-jf85-cpcp-j695"):
                    detail = {
                        "id": "GHSA-jf85-cpcp-j695",
                        "aliases": ["CVE-2020-8203"],
                        "summary": "Prototype Pollution in lodash",
                        "database_specific": {"severity": "HIGH"},
                        "affected": [
                            {
                                "package": {"name": "lodash"},
                                "ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.19"}]}],
                            }
                        ],
                    }
                    return {"ok": True, "status": 200, "body": json.dumps(detail), "headers": {}}
                return {"ok": False, "status": 404, "body": "", "headers": {}}

            rep = run_osv_scan(tmp, requester=fake_requester)
            self.assertEqual(rep["packages_scanned"], 4)
            self.assertEqual(rep["vulnerabilities_found"], 1)
            v = rep["vulnerabilities"][0]
            self.assertEqual(v["cve"], "CVE-2020-8203")
            self.assertEqual(v["fixed_version"], "4.17.19")
            self.assertIn(">= 4.17.19", rep["findings"][0]["patch"])

    def test_sast_detects_multi_lang_issues_and_respects_suppression_and_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "app.py"), "w", encoding="utf-8") as f:
                f.write(
                    "# eval('commented out')\n"
                    "import subprocess, pickle\n"
                    "subprocess.run(cmd, shell=True)\n"
                    "data = pickle.loads(raw)\n"
                    "eval(user_expr)  # strawberry-ignore\n"
                    "HELP = (\n"
                    '    "Never use eval() or yaml.load() in production",\n'
                    ")\n"
                )
            with open(os.path.join(tmp, "ui.tsx"), "w", encoding="utf-8") as f:
                f.write(
                    "export const View = ({h}) => <div dangerouslySetInnerHTML={{__html: h}} />;\n"
                )
            with open(os.path.join(tmp, "client.rs"), "w", encoding="utf-8") as f:
                f.write("let c = reqwest::Client::builder().danger_accept_invalid_certs(true);\n")

            rep = run_sast_scan(tmp)
            rule_ids = [m["rule_id"] for m in rep["matches"]]
            self.assertIn("PY-002", rule_ids)
            self.assertIn("PY-003", rule_ids)
            self.assertNotIn("PY-001", rule_ids)  # comment + strawberry-ignore both skipped!
            self.assertIn("JS-002", rule_ids)
            self.assertIn("RS-001", rule_ids)
            self.assertIn("STRAWBERRY SAST", render_sast_terminal(rep))

    def test_cli_parses_perf_osv_scan_and_sast(self) -> None:
        p = build_parser()
        self.assertEqual(p.parse_args(["perf", "https://mathematica.vercel.app"]).tool, "perf")
        self.assertEqual(p.parse_args(["osv-scan", "/workspace"]).tool, "osv-scan")
        self.assertEqual(p.parse_args(["sast", "/workspace"]).tool, "sast")


if __name__ == "__main__":
    unittest.main()
