"""Command-line entrypoint for the `strawberry` Agent OS AppSec & DevTools toolbox."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from strawberry import __version__
from strawberry.tools.api_schema import render_api_schema_terminal, run_api_schema_audit
from strawberry.tools.auth_session import render_auth_session_terminal, run_auth_session_audit
from strawberry.tools.cdp import (
    inspect_url_with_cdp,
    render_cdp_terminal_summary,
    write_cdp_artifacts,
)
from strawberry.tools.common import emit_dashboard_update, save_json_and_md
from strawberry.tools.crawler import crawl_site, render_ascii_tree, write_sitemap_artifacts
from strawberry.tools.dep_audit import render_dep_audit_terminal, run_dep_audit
from strawberry.tools.dir_probe import render_dir_probe_terminal, run_dir_probe
from strawberry.tools.headers_cors import render_headers_cors_terminal, run_headers_cors_audit
from strawberry.tools.input_audit import render_input_audit_terminal, run_input_audit
from strawberry.tools.lazy_loader import (
    DEFENSIVE_TOOL_REGISTRY,
    ensure_tool_installed,
    list_lazy_tool_status,
)
from strawberry.tools.nslookup import (
    render_nslookup_markdown,
    render_nslookup_terminal,
    run_nslookup,
)
from strawberry.tools.osv_scan import render_osv_scan_terminal, run_osv_scan
from strawberry.tools.perf import render_perf_terminal, run_perf_audit
from strawberry.tools.port_audit import render_port_audit_terminal, run_port_audit
from strawberry.tools.pro_code import (
    render_pro_tool_terminal,
    run_checkov,
    run_eco_audit,
    run_gitleaks,
    run_hadolint,
    run_sbom_and_grype,
    run_semgrep,
    run_trivy,
)
from strawberry.tools.pro_web import run_schemathesis, run_testssl, run_zap_baseline
from strawberry.tools.rate_limit import render_rate_limit_terminal, run_rate_limit_audit
from strawberry.tools.report import (
    aggregate_reports,
    render_security_report_markdown,
    render_security_report_terminal,
)
from strawberry.tools.sast import render_sast_terminal, run_sast_scan
from strawberry.tools.secrets_scan import render_secrets_scan_terminal, run_secrets_scan
from strawberry.tools.state_graph import (
    plan_state_graph,
    render_state_graph_terminal,
    run_state_graph,
    save_state_graph,
)
from strawberry.tools.tech_fingerprint import (
    render_tech_fingerprint_terminal,
    run_tech_fingerprint,
)
from strawberry.tools.tls_audit import render_tls_terminal, run_tls_audit

TOOL_CATALOG = [
    ("crawl", "BFS web crawler, link-graph mapper & detailed sitemap generator"),
    ("cdp", "Chrome DevTools Protocol inspector (network, cookies, storage, console, perf, screenshots)"),
    ("nslookup", "DNS record lookup (A/AAAA/CNAME/MX/NS/TXT/SOA/CAA/DMARC) & takeover audit"),
    ("tls-audit", "TLS protocol/cipher/certificate expiry & HTTP->HTTPS redirect/HSTS auditor"),
    ("headers-cors", "Deep CSP, HSTS, XFO, XCTO, Referrer/Permissions-Policy & CORS reflection auditor"),
    ("auth-session", "Cookie flags (HttpOnly/Secure/SameSite), CSRF form, Cache-Control & JWT hygiene"),
    ("input-audit", "Benign HTML form validation, canary reflection & verbose error leakage auditor"),
    ("secrets-scan", "Client-side HTML/JS bundle secret key & source-map exposure scanner"),
    ("dir-probe", "Defensive misconfiguration & sensitive file exposure checker"),
    ("dep-audit", "Workspace manifest & legacy frontend JS / SRI dependency auditor"),
    ("rate-limit", "RateLimit header & HTTP OPTIONS method hygiene check"),
    ("graphql-openapi", "Exposed OpenAPI/Swagger & GraphQL introspection detector"),
    ("tech-fingerprint", "Server banner, X-Powered-By & meta generator disclosure auditor"),
    ("port-audit", "Web transport hygiene check (port 80 redirect vs port 443 HTTPS)"),
    ("perf", "Core Web Vitals (TTFB/FCP/LCP/CLS) & asset budget auditor via Chromium CDP"),
    ("osv-scan", "Live CVE scanner querying OSV.dev for lockfile/manifest dependencies"),
    ("sast", "Multi-language static security code analyzer (Python/JS/TS/Rust/Go/secrets)"),
    ("trivy", "Trivy SCA, IaC misconfiguration & secret scanner (appsec-pro)"),
    ("gitleaks", "Gitleaks full Git commit history & directory secret scanner (appsec-pro)"),
    ("semgrep", "Semgrep AST-based OWASP Top 10 SAST scanner (appsec-pro)"),
    ("checkov", "Checkov IaC & CI/CD policy auditor (Dockerfile/GH Actions/Terraform/K8s)"),
    ("sbom", "Syft CycloneDX SBOM generator + Grype CVE matcher (appsec-pro)"),
    ("hadolint", "Hadolint Dockerfile security & best-practice linter (appsec-pro)"),
    ("eco-audit", "Ecosystem-native security linters (Bandit + cargo-audit + npm audit)"),
    ("testssl", "testssl.sh deep TLS protocol, cipher suite & cert chain auditor"),
    ("schemathesis", "Schemathesis OpenAPI/GraphQL API contract conformance validator"),
    ("zap-baseline", "OWASP ZAP headless passive baseline web application auditor"),
    ("report", "Aggregates tool JSON outputs into a prioritized remediation & patch report"),
    ("plan", "Builds a targeted JSON state graph (`state_graph.json`) for the user's request"),
    ("run-graph", "Executes a saved `state_graph.json` step-by-step with on-demand lazy tool loading"),
    ("smart", "Plans `state_graph.json` from a natural-language request and runs it immediately"),
    ("install", "Lazily downloads/installs a specific defensive tool binary on demand"),
    ("audit", "Runs the full defensive AppSec suite end-to-end and generates a master report"),
]


def _add_common_target_args(p: argparse.ArgumentParser, default_out: str) -> None:
    p.add_argument("target", help="Target domain or HTTP/HTTPS URL")
    p.add_argument("-o", "--out-dir", default=default_out, help=f"Output directory (default: {default_out})")
    p.add_argument("--json", action="store_true", help="Print full JSON report to stdout")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="strawberry",
        description="Strawberry — Defensive AppSec & DevTools Toolbox inside krunbox",
    )
    parser.add_argument("-V", "--version", action="version", version=f"strawberry {__version__}")

    sub = parser.add_subparsers(dest="tool", required=True)
    sub.add_parser("tools", help="List all installed tools in the strawberry toolbox")

    # 1. crawl
    crawl = sub.add_parser("crawl", help="Crawl site, map links, and generate detailed sitemap")
    crawl.add_argument("url", help="Starting HTTP/HTTPS URL")
    crawl.add_argument("-o", "--out-dir", default="strawberry_audit", help="Output directory")
    crawl.add_argument("--max-pages", type=int, default=100)
    crawl.add_argument("--max-depth", type=int, default=5)
    crawl.add_argument("--timeout", type=float, default=15.0)
    crawl.add_argument("--delay-ms", type=int, default=0)
    crawl.add_argument("--allow-subdomains", action="store_true")
    crawl.add_argument("--json", action="store_true")

    # 2. cdp
    cdp = sub.add_parser("cdp", help="Chrome DevTools Protocol inspector (Chromium)")
    cdp.add_argument("url", help="Target HTTP/HTTPS URL")
    cdp.add_argument("-o", "--out-dir", default="strawberry_audit")
    cdp.add_argument(
        "--focus",
        choices=["all", "network", "cookies", "storage", "console", "security", "performance"],
        default="all",
    )
    cdp.add_argument("--wait-ms", type=int, default=1500)
    cdp.add_argument("--timeout", type=float, default=30.0)
    cdp.add_argument("--eval", dest="eval_js", default=None)
    cdp.add_argument("--screenshot", default=None)
    cdp.add_argument("--json", action="store_true")

    # 3. nslookup
    ns = sub.add_parser("nslookup", help="DNS records & domain security posture lookup")
    _add_common_target_args(ns, "strawberry_audit")
    ns.add_argument("--types", default="", help="Comma-separated record types (default: A,AAAA,CNAME,MX,NS,TXT,SOA,CAA)")

    # 4. tls-audit
    tls = sub.add_parser("tls-audit", help="TLS protocol, cipher, cert expiry & HTTPS audit")
    _add_common_target_args(tls, "strawberry_audit")

    # 5. headers-cors
    hc = sub.add_parser("headers-cors", help="HTTP security headers, CSP & CORS audit")
    _add_common_target_args(hc, "strawberry_audit")

    # 6. auth-session
    auth = sub.add_parser("auth-session", help="Cookie flags, CSRF form & JWT hygiene audit")
    _add_common_target_args(auth, "strawberry_audit")
    auth.add_argument("--jwt", default=None, help="Optional JWT string to audit passively")

    # 7. input-audit
    inp = sub.add_parser("input-audit", help="Benign form validation & reflection hygiene audit")
    _add_common_target_args(inp, "strawberry_audit")

    # 8. secrets-scan
    sec = sub.add_parser("secrets-scan", help="Client HTML/JS secret & source-map scanner")
    _add_common_target_args(sec, "strawberry_audit")

    # 9. dir-probe
    dp = sub.add_parser("dir-probe", help="Sensitive path & misconfiguration exposure check")
    _add_common_target_args(dp, "strawberry_audit")

    # 10. dep-audit
    dep = sub.add_parser("dep-audit", help="Manifest & frontend library/SRI dependency audit")
    dep.add_argument("target", nargs="?", default=None, help="Optional target URL")
    dep.add_argument("--workspace", default=".", help="Workspace dir for package.json/requirements.txt")
    dep.add_argument("-o", "--out-dir", default="strawberry_audit")
    dep.add_argument("--json", action="store_true")

    # 11. rate-limit
    rl = sub.add_parser("rate-limit", help="RateLimit headers & HTTP OPTIONS methods audit")
    _add_common_target_args(rl, "strawberry_audit")

    # 12. graphql-openapi
    api = sub.add_parser("graphql-openapi", help="Exposed OpenAPI/Swagger & GraphQL introspection audit")
    _add_common_target_args(api, "strawberry_audit")

    # 13. tech-fingerprint
    tf = sub.add_parser("tech-fingerprint", help="Server banner & framework disclosure audit")
    _add_common_target_args(tf, "strawberry_audit")

    # 14. port-audit
    pa = sub.add_parser("port-audit", help="Web transport audit (HTTP 80 vs HTTPS 443)")
    _add_common_target_args(pa, "strawberry_audit")

    # 15. perf
    pf = sub.add_parser("perf", help="Core Web Vitals & performance budget audit (Chromium CDP)")
    _add_common_target_args(pf, "strawberry_audit")
    pf.add_argument("--wait-ms", type=int, default=1500, help="Post-load settle time in ms (default: 1500)")
    pf.add_argument("--timeout", type=float, default=30.0, help="CDP timeout in seconds (default: 30)")

    # 16. osv-scan
    osv = sub.add_parser("osv-scan", help="Live OSV.dev CVE scan across workspace lockfiles/manifests")
    osv.add_argument("workspace", nargs="?", default=".", help="Workspace directory to scan (default: .)")
    osv.add_argument("-o", "--out-dir", default="strawberry_audit", help="Output directory")
    osv.add_argument("--json", action="store_true", help="Print full JSON report to stdout")

    # 17. sast
    sast_p = sub.add_parser("sast", help="Multi-language static security analyzer (SAST)")
    sast_p.add_argument("workspace", nargs="?", default=".", help="Workspace directory to scan (default: .)")
    sast_p.add_argument("-o", "--out-dir", default="strawberry_audit", help="Output directory")
    sast_p.add_argument("--json", action="store_true", help="Print full JSON report to stdout")

    # 18-24. Pro Code & IaC tools (appsec-pro snapshot)
    for name, help_txt in [
        ("trivy", "Trivy filesystem CVE, IaC misconfig & secret scan"),
        ("gitleaks", "Gitleaks full Git history & directory secret scan"),
        ("checkov", "Checkov IaC & CI/CD policy audit"),
        ("sbom", "Syft CycloneDX SBOM + Grype CVE scan"),
        ("hadolint", "Hadolint Dockerfile security linter"),
        ("eco-audit", "Bandit + cargo-audit + npm audit ecosystem security linters"),
    ]:
        p = sub.add_parser(name, help=help_txt)
        p.add_argument("workspace", nargs="?", default=".", help="Workspace directory (default: .)")
        p.add_argument("-o", "--out-dir", default="strawberry_audit", help="Output directory")
        p.add_argument("--json", action="store_true")

    sem = sub.add_parser("semgrep", help="Semgrep AST-based OWASP Top 10 SAST scan")
    sem.add_argument("workspace", nargs="?", default=".", help="Workspace directory (default: .)")
    sem.add_argument("--config", default="p/owasp-top-ten", help="Semgrep ruleset/config (default: p/owasp-top-ten)")
    sem.add_argument("-o", "--out-dir", default="strawberry_audit")
    sem.add_argument("--json", action="store_true")

    # 25-27. Pro Web/API tools (appsec-pro snapshot)
    ts = sub.add_parser("testssl", help="testssl.sh deep TLS protocol & cipher suite audit")
    _add_common_target_args(ts, "strawberry_audit")

    sch = sub.add_parser("schemathesis", help="Schemathesis OpenAPI/GraphQL API contract conformance check")
    sch.add_argument("schema", help="OpenAPI/GraphQL schema URL or local file path")
    sch.add_argument("--base-url", default=None, help="Target API base URL")
    sch.add_argument("--max-examples", type=int, default=5)
    sch.add_argument("-o", "--out-dir", default="strawberry_audit")
    sch.add_argument("--json", action="store_true")

    zap = sub.add_parser("zap-baseline", help="OWASP ZAP headless passive baseline web audit")
    _add_common_target_args(zap, "strawberry_audit")

    # 28. report
    rep = sub.add_parser("report", help="Aggregate all tool outputs into a prioritized remediation report")
    rep.add_argument("-i", "--in-dir", default="strawberry_audit", help="Directory containing tool JSON reports")
    rep.add_argument("--json", action="store_true")

    # State-graph planner, runner, smart wrapper & lazy installer
    pl = sub.add_parser("plan", help="Generate a targeted JSON state graph (`state_graph.json`) for a request")
    pl.add_argument("request", help="Natural-language security/perf/QA goal")
    pl.add_argument("--target", default=None, help="Target HTTP/HTTPS URL or domain")
    pl.add_argument("--workspace", default=".", help="Workspace directory (default: .)")
    pl.add_argument("--schema", default=None, help="Optional OpenAPI/GraphQL schema for schemathesis")
    pl.add_argument("-o", "--out-dir", default="strawberry_audit")
    pl.add_argument("--graph", default=None, help="Path to save state_graph.json (default: <out-dir>/state_graph.json)")
    pl.add_argument("--json", action="store_true")

    rg = sub.add_parser("run-graph", help="Walk and execute a saved state_graph.json with lazy tool loading")
    rg.add_argument("graph", help="Path to state_graph.json")
    rg.add_argument("-o", "--out-dir", default=None, help="Override output directory")
    rg.add_argument("--no-lazy-install", action="store_true", help="Do not auto-download missing tool binaries")
    rg.add_argument("--json", action="store_true")

    sm = sub.add_parser("smart", help="Plan state_graph.json for a request and execute it with lazy loading")
    sm.add_argument("request", help="Natural-language security/perf/QA goal")
    sm.add_argument("--target", default=None, help="Target HTTP/HTTPS URL or domain")
    sm.add_argument("--workspace", default=".", help="Workspace directory (default: .)")
    sm.add_argument("--schema", default=None, help="Optional OpenAPI/GraphQL schema")
    sm.add_argument("-o", "--out-dir", default="strawberry_audit")
    sm.add_argument("--no-lazy-install", action="store_true", help="Disable on-demand binary installation")
    sm.add_argument("--json", action="store_true")

    inst = sub.add_parser("install", help="Lazily install an approved defensive tool binary (or list status)")
    inst.add_argument("tool_name", nargs="?", default="list", help="Tool name to install, or `list` to show status")
    inst.add_argument("--json", action="store_true")

    # Meta-command: audit (runs the full non-destructive defensive suite)
    aud = sub.add_parser("audit", help="Run the full defensive AppSec suite against a target application")
    aud.add_argument("target", help="Target domain or HTTP/HTTPS URL")
    aud.add_argument("-o", "--out-dir", default="strawberry_audit")
    aud.add_argument("--workspace", default=".", help="Local workspace directory for code/SCA/IaC tools (default: .)")
    aud.add_argument("--max-pages", type=int, default=15, help="Max pages for crawl stage (default: 15)")
    aud.add_argument("--with-cdp", action="store_true", help="Include Headless Chromium CDP & Core Web Vitals perf audit")
    aud.add_argument("--pro", action="store_true", help="Include appsec-pro tools (trivy, gitleaks, sbom, hadolint, eco-audit, checkov)")
    aud.add_argument("--screenshot", default=None, help="Optional screenshot filename inside out-dir when --with-cdp is set")

    return parser


def _simple_md(title: str, terminal_summary: str, findings: List[dict]) -> str:
    lines = [f"# {title}", "", "```text", terminal_summary.rstrip(), "```", "", "## Findings & Patches", ""]
    if not findings:
        lines.append("_No issues detected._")
    else:
        for f in findings:
            lines.append(f"- **[{f['severity'].upper()}] {f['title']}** — {f['detail']}  \n  *Patch:* {f['patch']}")
    return "\n".join(lines) + "\n"


def _finish_tool(
    tool_key: str,
    target: str,
    summary_line: str,
    payload: dict,
    terminal_text: str,
    out_dir: str,
    as_json: bool,
    md_text: Optional[str] = None,
    stem: Optional[str] = None,
) -> int:
    findings = payload.get("findings") or []
    written = save_json_and_md(
        out_dir,
        stem or tool_key.replace("-", "_"),
        payload,
        md_text if md_text is not None else _simple_md(f"Strawberry `{tool_key}`", terminal_text, findings),
    )
    if as_json:
        print(json.dumps(payload, indent=2))
    else:
        print(terminal_text.rstrip())
        print(f"Saved: {written['json']} | {written['markdown']}")
    emit_dashboard_update(tool_key, target, summary_line, findings)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.tool == "tools":
        print(f"strawberry {__version__} — Agent OS AppSec & DevTools Toolbox ({len(TOOL_CATALOG)} commands)")
        for name, desc in TOOL_CATALOG:
            print(f"  - {name:<17}: {desc}")
        return 0

    if args.tool == "crawl":
        sitemap = crawl_site(
            start_url=args.url,
            max_pages=args.max_pages,
            max_depth=args.max_depth,
            timeout=args.timeout,
            delay_ms=args.delay_ms,
            allow_subdomains=args.allow_subdomains,
        )
        written = write_sitemap_artifacts(sitemap, args.out_dir)
        s = sitemap["summary"]
        if args.json:
            print(json.dumps(sitemap, indent=2))
        else:
            print(render_ascii_tree(sitemap).rstrip())
            print(f"\nSaved: {written['json']} | {written['markdown']} | {written['xml']}")
        crawl_findings = [
            {
                "severity": "medium",
                "tool": "crawl",
                "title": f"Broken internal link `{b['path']}` ({b['status']})",
                "detail": str(b.get("error", "")),
                "patch": "Fix or remove the broken link.",
            }
            for b in sitemap["broken_links"]
        ]
        emit_dashboard_update(
            "crawl",
            args.url,
            f"{s['pages_crawled']} pages • {s['internal_connections']} links • {s['broken_links']} broken",
            crawl_findings,
        )
        return 0

    if args.tool == "cdp":
        report = inspect_url_with_cdp(
            url=args.url,
            wait_ms=args.wait_ms,
            timeout=args.timeout,
            eval_js=args.eval_js,
            screenshot_path=args.screenshot,
        )
        written = write_cdp_artifacts(report, args.out_dir)
        s = report["summary"]
        if args.json:
            print(json.dumps(report if args.focus == "all" else report.get(args.focus, report), indent=2))
        elif args.focus != "all":
            print(f"STRAWBERRY CDP [{args.focus.upper()}] — {report['target_url']}")
            print(json.dumps(report.get(args.focus, {}), indent=2))
            print(f"\nSaved: {written['json']} | {written['markdown']}")
        else:
            print(render_cdp_terminal_summary(report).rstrip())
            print(f"\nSaved: {written['json']} | {written['markdown']}")
        cdp_findings = [
            {
                "severity": "medium",
                "tool": "cdp",
                "title": f"Failed network resource: {fr['url']} ({fr.get('status')})",
                "detail": str(fr.get("error") or f"HTTP {fr.get('status')}"),
                "patch": "Restore missing asset or remove dead reference.",
            }
            for fr in report["network"]["failed_requests"][:5]
        ]
        emit_dashboard_update(
            "cdp",
            args.url,
            f"{report['browser']} • {s['total_requests']} reqs • {s['cookies']} cookies • hdrs {s['security_headers_score']}",
            cdp_findings,
        )
        return 0

    if args.tool == "nslookup":
        rtypes = [t.strip() for t in args.types.split(",") if t.strip()] if args.types else None
        rep = run_nslookup(args.target, record_types=rtypes)
        s = rep["summary"]
        return _finish_tool(
            "nslookup",
            rep["target_url"],
            f"A={s['a_records']} AAAA={s['aaaa_records']} CNAME={s['cname_records']} CAA={s['caa_records']}",
            rep,
            render_nslookup_terminal(rep),
            args.out_dir,
            args.json,
            md_text=render_nslookup_markdown(rep),
        )

    if args.tool == "tls-audit":
        rep = run_tls_audit(args.target)
        t = rep["tls"]
        return _finish_tool(
            "tls-audit",
            rep["target_url"],
            f"{t.get('protocol', 'ERR')} • {t.get('days_until_expiry', '?')}d left • HSTS={'ON' if rep['hsts'] else 'OFF'}",
            rep,
            render_tls_terminal(rep),
            args.out_dir,
            args.json,
        )

    if args.tool == "headers-cors":
        rep = run_headers_cors_audit(args.target)
        return _finish_tool(
            "headers-cors",
            rep["target_url"],
            f"Headers {rep['score']} • CORS={rep['cors']['allow_origin'] or 'strict'}",
            rep,
            render_headers_cors_terminal(rep),
            args.out_dir,
            args.json,
        )

    if args.tool == "auth-session":
        rep = run_auth_session_audit(args.target, jwt_token=args.jwt)
        return _finish_tool(
            "auth-session",
            rep["target_url"],
            f"{len(rep['cookies_checked'])} cookies • {rep['post_forms_found']} POST forms • {len(rep['findings'])} issues",
            rep,
            render_auth_session_terminal(rep),
            args.out_dir,
            args.json,
        )

    if args.tool == "input-audit":
        rep = run_input_audit(args.target)
        return _finish_tool(
            "input-audit",
            rep["target_url"],
            f"{rep['forms_found']} forms • reflected={rep['canary_reflected']} • {len(rep['findings'])} issues",
            rep,
            render_input_audit_terminal(rep),
            args.out_dir,
            args.json,
        )

    if args.tool == "secrets-scan":
        rep = run_secrets_scan(args.target)
        return _finish_tool(
            "secrets-scan",
            rep["target_url"],
            f"{rep['assets_scanned']} assets scanned • {len(rep['findings'])} issues",
            rep,
            render_secrets_scan_terminal(rep),
            args.out_dir,
            args.json,
        )

    if args.tool == "dir-probe":
        rep = run_dir_probe(args.target)
        return _finish_tool(
            "dir-probe",
            rep["target_url"],
            f"{rep['paths_checked']} paths checked • {len(rep['findings'])} issues",
            rep,
            render_dir_probe_terminal(rep),
            args.out_dir,
            args.json,
        )

    if args.tool == "dep-audit":
        rep = run_dep_audit(target=args.target, workspace_dir=args.workspace)
        return _finish_tool(
            "dep-audit",
            rep["target_url"],
            f"{rep['dependencies_counted']} deps • SRI missing={rep['external_scripts_missing_sri']}",
            rep,
            render_dep_audit_terminal(rep),
            args.out_dir,
            args.json,
        )

    if args.tool == "rate-limit":
        rep = run_rate_limit_audit(args.target)
        return _finish_tool(
            "rate-limit",
            rep["target_url"],
            f"{len(rep['rate_limit_headers'])} RL hdrs • OPTIONS={rep['options_status']}",
            rep,
            render_rate_limit_terminal(rep),
            args.out_dir,
            args.json,
        )

    if args.tool == "graphql-openapi":
        rep = run_api_schema_audit(args.target)
        return _finish_tool(
            "graphql-openapi",
            rep["target_url"],
            f"OpenAPI={len(rep['exposed_openapi_specs'])} • GraphQL={len(rep['graphql_introspection_enabled'])}",
            rep,
            render_api_schema_terminal(rep),
            args.out_dir,
            args.json,
        )

    if args.tool == "tech-fingerprint":
        rep = run_tech_fingerprint(args.target)
        return _finish_tool(
            "tech-fingerprint",
            rep["target_url"],
            f"{', '.join(rep['cdn_platform']) or 'generic'} • {len(rep['findings'])} disclosures",
            rep,
            render_tech_fingerprint_terminal(rep),
            args.out_dir,
            args.json,
        )

    if args.tool == "port-audit":
        rep = run_port_audit(args.target)
        svcs = rep["services"]
        return _finish_tool(
            "port-audit",
            rep["target_url"],
            f"80->{svcs['http_80']['status']} • 443->{svcs['https_443']['status']}",
            rep,
            render_port_audit_terminal(rep),
            args.out_dir,
            args.json,
        )

    if args.tool == "perf":
        rep = run_perf_audit(args.target, wait_ms=args.wait_ms, timeout=args.timeout)
        v = rep["vitals"]
        return _finish_tool(
            "perf",
            rep["target_url"],
            f"Score {rep['score']}/100 • FCP={v['fcp_ms']}ms LCP={v['lcp_ms']}ms CLS={v['cls']}",
            rep,
            render_perf_terminal(rep),
            args.out_dir,
            args.json,
        )

    if args.tool == "osv-scan":
        rep = run_osv_scan(workspace_dir=args.workspace)
        return _finish_tool(
            "osv-scan",
            rep["target_url"],
            f"{rep['packages_scanned']} pkgs • {rep['vulnerabilities_found']} CVEs",
            rep,
            render_osv_scan_terminal(rep),
            args.out_dir,
            args.json,
        )

    if args.tool == "sast":
        rep = run_sast_scan(workspace_dir=args.workspace)
        return _finish_tool(
            "sast",
            rep["target_url"],
            f"{rep['files_scanned']} files • {rep['matches_found']} issues",
            rep,
            render_sast_terminal(rep),
            args.out_dir,
            args.json,
        )

    if args.tool == "trivy":
        rep = run_trivy(workspace_dir=args.workspace)
        return _finish_tool(
            "trivy",
            rep["target_url"],
            f"{len(rep['findings'])} issues",
            rep,
            render_pro_tool_terminal("TRIVY SCA/IAC/SECRETS", rep),
            args.out_dir,
            args.json,
        )

    if args.tool == "gitleaks":
        rep = run_gitleaks(workspace_dir=args.workspace)
        return _finish_tool(
            "gitleaks",
            rep["target_url"],
            f"{rep.get('mode', 'dir')} • {len(rep['findings'])} leaks",
            rep,
            render_pro_tool_terminal("GITLEAKS SECRETS", rep, f"Mode: {rep.get('mode', 'dir')}"),
            args.out_dir,
            args.json,
        )

    if args.tool == "semgrep":
        rep = run_semgrep(workspace_dir=args.workspace, config=args.config)
        return _finish_tool(
            "semgrep",
            rep["target_url"],
            f"{args.config} • {len(rep['findings'])} issues",
            rep,
            render_pro_tool_terminal("SEMGREP AST SAST", rep, f"Config: {args.config}"),
            args.out_dir,
            args.json,
        )

    if args.tool == "checkov":
        rep = run_checkov(workspace_dir=args.workspace)
        return _finish_tool(
            "checkov",
            rep["target_url"],
            f"pass={rep.get('passed_checks', 0)} fail={len(rep['findings'])}",
            rep,
            render_pro_tool_terminal("CHECKOV IAC AUDIT", rep, f"Passed Checks: {rep.get('passed_checks', 0)}"),
            args.out_dir,
            args.json,
        )

    if args.tool == "sbom":
        rep = run_sbom_and_grype(workspace_dir=args.workspace, out_dir=args.out_dir)
        return _finish_tool(
            "sbom",
            rep["target_url"],
            f"{rep.get('components_cataloged', 0)} comps • {len(rep['findings'])} CVEs",
            rep,
            render_pro_tool_terminal(
                "SYFT SBOM + GRYPE CVE",
                rep,
                f"SBOM: {rep.get('sbom_file', '-')} | Components: {rep.get('components_cataloged', 0)}",
            ),
            args.out_dir,
            args.json,
        )

    if args.tool == "hadolint":
        rep = run_hadolint(workspace_dir=args.workspace)
        return _finish_tool(
            "hadolint",
            rep["target_url"],
            f"{len(rep.get('dockerfiles_scanned', []))} Dockerfiles • {len(rep['findings'])} issues",
            rep,
            render_pro_tool_terminal(
                "HADOLINT DOCKERFILE",
                rep,
                f"Dockerfiles: {', '.join(rep.get('dockerfiles_scanned', [])) or '(none)'}",
            ),
            args.out_dir,
            args.json,
        )

    if args.tool == "eco-audit":
        rep = run_eco_audit(workspace_dir=args.workspace)
        return _finish_tool(
            "eco-audit",
            rep["target_url"],
            f"{'+'.join(rep.get('ecosystems_run', [])) or 'none'} • {len(rep['findings'])} issues",
            rep,
            render_pro_tool_terminal(
                "ECOSYSTEM LINTERS",
                rep,
                f"Auditors Run: {', '.join(rep.get('ecosystems_run', [])) or '(none)'}",
            ),
            args.out_dir,
            args.json,
        )

    if args.tool == "testssl":
        rep = run_testssl(args.target)
        return _finish_tool(
            "testssl",
            rep["target_url"],
            f"{len(rep['findings'])} TLS issues",
            rep,
            render_pro_tool_terminal("TESTSSL.SH DEEP TLS", rep),
            args.out_dir,
            args.json,
        )

    if args.tool == "schemathesis":
        rep = run_schemathesis(args.schema, base_url=args.base_url, max_examples=args.max_examples)
        return _finish_tool(
            "schemathesis",
            rep["target_url"],
            f"{len(rep['findings'])} contract issues",
            rep,
            render_pro_tool_terminal("SCHEMATHESIS API CONTRACT", rep),
            args.out_dir,
            args.json,
        )

    if args.tool == "zap-baseline":
        rep = run_zap_baseline(args.target)
        return _finish_tool(
            "zap-baseline",
            rep["target_url"],
            f"{len(rep['findings'])} passive alerts",
            rep,
            render_pro_tool_terminal("OWASP ZAP PASSIVE BASELINE", rep),
            args.out_dir,
            args.json,
        )

    if args.tool == "report":
        rep = aggregate_reports(args.in_dir)
        c = rep["severity_counts"]
        return _finish_tool(
            "report",
            rep["target_url"] or args.in_dir,
            f"C:{c['critical']} H:{c['high']} M:{c['medium']} L:{c['low']} I:{c['info']}",
            rep,
            render_security_report_terminal(rep),
            args.in_dir,
            args.json,
            md_text=render_security_report_markdown(rep),
            stem="security_report",
        )

    if args.tool == "plan":
        graph = plan_state_graph(
            request=args.request,
            target=args.target,
            workspace=args.workspace,
            out_dir=args.out_dir,
            schema=args.schema,
        )
        gpath = args.graph or os.path.join(args.out_dir, "state_graph.json")
        save_state_graph(graph, gpath)
        if args.json:
            print(json.dumps(graph, indent=2))
        else:
            print(render_state_graph_terminal(graph).rstrip())
            print(f"\nSaved state graph: {gpath}")
        return 0

    if args.tool == "run-graph":
        graph = run_state_graph(
            graph_path=args.graph,
            lazy_install=not args.no_lazy_install,
            out_dir_override=args.out_dir,
        )
        if args.json:
            print(json.dumps(graph, indent=2))
        else:
            print("\n" + render_state_graph_terminal(graph).rstrip())
            print(f"Updated state graph: {args.graph}")
        return 0

    if args.tool == "smart":
        graph = plan_state_graph(
            request=args.request,
            target=args.target,
            workspace=args.workspace,
            out_dir=args.out_dir,
            schema=args.schema,
        )
        gpath = os.path.join(args.out_dir, "state_graph.json")
        save_state_graph(graph, gpath)
        if not args.json:
            print(render_state_graph_terminal(graph).rstrip())
            print(f"Saved state graph: {gpath}\n")
        final_graph = run_state_graph(graph_path=gpath, lazy_install=not args.no_lazy_install)
        if args.json:
            print(json.dumps(final_graph, indent=2))
        else:
            print("\n" + render_state_graph_terminal(final_graph).rstrip())
        return 0

    if args.tool == "install":
        if args.tool_name == "list":
            rows = list_lazy_tool_status()
            if args.json:
                print(json.dumps(rows, indent=2))
            else:
                print(f"STRAWBERRY LAZY-LOAD REGISTRY ({len(rows)} defensive tools)")
                for r in rows:
                    mark = "✓ installed" if r["installed"] else "○ lazy-load"
                    print(f"  {r['tool']:<15} [{mark:<11}] bins={','.join(r['binaries']):<14} — {r['description']}")
            return 0
        res = ensure_tool_installed(args.tool_name)
        if args.json:
            print(json.dumps(res, indent=2))
        elif res["installed"]:
            tag = "already installed" if res["already_installed"] else f"lazy-installed in {res['elapsed_ms']}ms"
            print(f"✓ `{args.tool_name}` ready ({tag})")
        else:
            print(f"✗ Failed to install `{args.tool_name}`: {res['error']}")
            return 1
        return 0

    if args.tool == "audit":
        os.makedirs(args.out_dir, exist_ok=True)
        steps = [
            ["nslookup", args.target, "-o", args.out_dir],
            ["tls-audit", args.target, "-o", args.out_dir],
            ["headers-cors", args.target, "-o", args.out_dir],
            ["auth-session", args.target, "-o", args.out_dir],
            ["input-audit", args.target, "-o", args.out_dir],
            ["secrets-scan", args.target, "-o", args.out_dir],
            ["dir-probe", args.target, "-o", args.out_dir],
            ["dep-audit", args.target, "-o", args.out_dir],
            ["rate-limit", args.target, "-o", args.out_dir],
            ["graphql-openapi", args.target, "-o", args.out_dir],
            ["tech-fingerprint", args.target, "-o", args.out_dir],
            ["port-audit", args.target, "-o", args.out_dir],
            ["osv-scan", args.workspace, "-o", args.out_dir],
            ["sast", args.workspace, "-o", args.out_dir],
            ["crawl", args.target, "-o", args.out_dir, "--max-pages", str(args.max_pages)],
        ]
        if args.with_cdp:
            cdp_argv = ["cdp", args.target, "-o", args.out_dir]
            if args.screenshot:
                cdp_argv += ["--screenshot", os.path.join(args.out_dir, args.screenshot)]
            steps.append(cdp_argv)
            steps.append(["perf", args.target, "-o", args.out_dir])
        if args.pro:
            steps.extend(
                [
                    ["gitleaks", args.workspace, "-o", args.out_dir],
                    ["hadolint", args.workspace, "-o", args.out_dir],
                    ["eco-audit", args.workspace, "-o", args.out_dir],
                    ["checkov", args.workspace, "-o", args.out_dir],
                    ["sbom", args.workspace, "-o", args.out_dir],
                    ["trivy", args.workspace, "-o", args.out_dir],
                ]
            )
        steps.append(["report", "-i", args.out_dir])

        for step_argv in steps:
            main(step_argv)
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
