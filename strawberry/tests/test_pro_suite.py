"""Unit tests for all 10 `appsec-pro` defensive tool wrappers in `strawberry`."""

from __future__ import annotations

import json
import os
import tempfile
import unittest

from strawberry.cli import build_parser
from strawberry.tools.pro_code import (
    parse_bandit_json,
    parse_cargo_audit_json,
    parse_checkov_json,
    parse_gitleaks_json,
    parse_grype_json,
    parse_hadolint_json,
    parse_npm_audit_json,
    parse_semgrep_json,
    parse_trivy_json,
    run_eco_audit,
    run_hadolint,
    run_trivy,
)
from strawberry.tools.pro_web import (
    parse_schemathesis_output,
    parse_testssl_json,
    parse_zap_xml,
    run_schemathesis,
)


class ProSuiteTest(unittest.TestCase):
    def test_trivy_gitleaks_semgrep_checkov_and_grype_parsers(self) -> None:
        trivy_raw = json.dumps(
            {
                "Results": [
                    {
                        "Target": "package-lock.json",
                        "Vulnerabilities": [
                            {"VulnerabilityID": "CVE-2024-0001", "PkgName": "express", "InstalledVersion": "4.18.0", "FixedVersion": "4.19.2", "Severity": "HIGH", "Title": "Open redirect"}
                        ],
                        "Misconfigurations": [
                            {"ID": "DS002", "Title": "Container runs as root", "Status": "FAIL", "Severity": "HIGH", "Resolution": "Add USER nonroot"}
                        ],
                    }
                ]
            }
        )
        self.assertEqual(len(parse_trivy_json(trivy_raw)), 2)

        gl_raw = json.dumps([{"RuleID": "aws-access-token", "File": "cfg.py", "StartLine": 4, "Commit": "abcdef123456"}])
        gl = parse_gitleaks_json(gl_raw)
        self.assertEqual(gl[0]["severity"], "critical")
        self.assertIn("cfg.py:4", gl[0]["title"])

        sg_raw = json.dumps(
            {
                "results": [
                    {
                        "check_id": "python.lang.security.audit.eval-detected",
                        "path": "app.py",
                        "start": {"line": 12},
                        "extra": {"severity": "ERROR", "message": "Avoid eval"},
                    }
                ]
            }
        )
        sg = parse_semgrep_json(sg_raw)
        self.assertEqual(sg[0]["severity"], "high")

        ckv_raw = json.dumps(
            {
                "summary": {"passed": 10},
                "results": {
                    "failed_checks": [
                        {"check_id": "CKV_DOCKER_2", "check_name": "Add HEALTHCHECK", "file_path": "/Dockerfile", "resource": "Dockerfile"}
                    ]
                },
            }
        )
        passed, ckv = parse_checkov_json(ckv_raw)
        self.assertEqual(passed, 10)
        self.assertEqual(len(ckv), 1)

        grype_raw = json.dumps(
            {
                "matches": [
                    {
                        "vulnerability": {"id": "GHSA-1234", "severity": "Critical", "fix": {"versions": ["2.0.1"]}},
                        "artifact": {"name": "openssl", "version": "1.1.1"},
                    }
                ]
            }
        )
        gr = parse_grype_json(grype_raw)
        self.assertEqual(gr[0]["severity"], "critical")
        self.assertIn(">= 2.0.1", gr[0]["patch"])

    def test_hadolint_eco_audit_and_web_pro_parsers(self) -> None:
        hl = parse_hadolint_json(json.dumps([{"code": "DL3008", "line": 3, "level": "warning", "message": "Pin versions in apt-get"}]), "Dockerfile")
        self.assertEqual(hl[0]["severity"], "medium")

        bd = parse_bandit_json(json.dumps({"results": [{"test_id": "B301", "filename": "a.py", "line_number": 9, "issue_severity": "HIGH", "issue_text": "Pickle used"}]}))
        self.assertEqual(bd[0]["severity"], "high")

        ca = parse_cargo_audit_json(json.dumps({"vulnerabilities": {"list": [{"advisory": {"id": "RUSTSEC-2024-0001", "title": "Bug"}, "package": {"name": "foo", "version": "0.1.0"}, "versions": {"patched": [">=0.2.0"]}}]}}))
        self.assertEqual(ca[0]["severity"], "high")

        na = parse_npm_audit_json(json.dumps({"vulnerabilities": {"axios": {"severity": "high", "range": "<1.6.0", "fixAvailable": True}}}))
        self.assertIn("npm audit fix", na[0]["patch"])

        ts = parse_testssl_json(json.dumps([{"id": "TLS1", "severity": "HIGH", "finding": "TLS 1.0 offered"}, {"id": "TLS1_3", "severity": "OK", "finding": "offered"}]))
        self.assertEqual(len(ts), 1)

        sch = parse_schemathesis_output("GET /users FAILED: 500 Server error", "openapi.json")
        self.assertEqual(sch[0]["severity"], "high")

        zap_xml = "<OWASPZAPReport><site><alerts><alertitem><name>Missing CSP</name><riskcode>2</riskcode><desc>&lt;p&gt;No CSP&lt;/p&gt;</desc><solution>Add CSP</solution></alertitem></alerts></site></OWASPZAPReport>"
        zp = parse_zap_xml(zap_xml)
        self.assertEqual(zp[0]["severity"], "medium")
        self.assertIn("[ZAP] Missing CSP", zp[0]["title"])

    def test_runners_and_cli_subcommands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "Dockerfile"), "w", encoding="utf-8") as f:
                f.write("FROM alpine:latest\n")
            with open(os.path.join(tmp, "app.py"), "w", encoding="utf-8") as f:
                f.write("print('hi')\n")

            rep_trivy = run_trivy(tmp, runner=lambda cmd, **kw: (0, '{"Results":[]}', ""))
            self.assertEqual(rep_trivy["findings"], [])

            rep_hl = run_hadolint(tmp, runner=lambda cmd, **kw: (0, '[{"code":"DL3007","line":1,"level":"warning","message":"Avoid latest"}]', ""))
            self.assertEqual(len(rep_hl["findings"]), 1)

            rep_eco = run_eco_audit(tmp, runner=lambda cmd, **kw: (0, '{"results":[]}', ""))
            self.assertEqual(rep_eco["ecosystems_run"], ["bandit"])

            rep_sch = run_schemathesis("openapi.json", runner=lambda cmd, **kw: (0, "All checks passed", ""))
            self.assertEqual(rep_sch["findings"], [])

        parser = build_parser()
        for sub in ("trivy", "gitleaks", "semgrep", "checkov", "sbom", "hadolint", "eco-audit"):
            self.assertEqual(parser.parse_args([sub, "."]).tool, sub)
        self.assertEqual(parser.parse_args(["testssl", "https://mathematica.vercel.app"]).tool, "testssl")
        self.assertEqual(parser.parse_args(["zap-baseline", "https://mathematica.vercel.app"]).tool, "zap-baseline")
        self.assertEqual(parser.parse_args(["schemathesis", "openapi.json"]).tool, "schemathesis")
        self.assertTrue(parser.parse_args(["audit", "https://mathematica.vercel.app", "--pro"]).pro)


if __name__ == "__main__":
    unittest.main()
