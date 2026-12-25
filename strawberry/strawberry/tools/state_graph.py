"""strawberry.tools.state_graph — Declarative JSON State-Graph Planner & Executor.

Instead of blindly running every tool against every target, `strawberry plan` analyzes the
user's request, target URL, and workspace contents to build a targeted JSON State Graph
(`state_graph.json`) containing only the relevant defensive AppSec/QA/Perf tools.

`strawberry run-graph` then traverses that JSON state graph step-by-step, lazily downloading
only the missing defensive binaries required by each state, evaluating conditional transitions
(e.g. enabling `testssl` if `tls-audit` flags an issue, or `auth-session` if `crawl` finds
forms), and updating `state_graph.json` after every state transition.
"""

from __future__ import annotations

import json
import os
import re
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from strawberry.tools.common import emit_dashboard_update, utc_now
from strawberry.tools.lazy_loader import (
    ensure_tool_installed,
    is_tool_installed,
    required_binaries_for_tool,
)


def _detect_workspace_signals(workspace_dir: str) -> Dict[str, bool]:
    signals = {
        "has_dockerfile": False,
        "has_lockfile": False,
        "has_code": False,
        "has_git": os.path.isdir(os.path.join(workspace_dir, ".git")),
        "has_iac": False,
    }
    if not os.path.isdir(workspace_dir):
        return signals

    skip = {".git", "node_modules", "target", "dist", "build", "__pycache__", ".venv", ".next"}
    for root, dirs, files in os.walk(workspace_dir):
        dirs[:] = [d for d in dirs if d not in skip]
        for fname in files:
            low = fname.lower()
            if fname == "Dockerfile" or fname.startswith("Dockerfile.") or low.endswith(".dockerfile"):
                signals["has_dockerfile"] = True
                signals["has_iac"] = True
            if fname in ("package-lock.json", "package.json", "Cargo.lock", "requirements.txt", "go.mod"):
                signals["has_lockfile"] = True
            if low.endswith((".py", ".js", ".jsx", ".ts", ".tsx", ".rs", ".go")):
                signals["has_code"] = True
            if low.endswith((".tf", ".yaml", ".yml")) and ("workflow" in root or "k8s" in root or "docker-compose" in low):
                signals["has_iac"] = True
    return signals


def _extract_url_from_request(request: str) -> Optional[str]:
    m = re.search(r"https?://[^\s'\"<>]+", request)
    return m.group(0).rstrip(".,);") if m else None


def plan_state_graph(
    request: str,
    target: Optional[str] = None,
    workspace: str = ".",
    out_dir: str = "strawberry_audit",
    schema: Optional[str] = None,
) -> Dict[str, Any]:
    """Build a tailored defensive JSON state graph from a natural-language user request."""
    resolved_target = target or _extract_url_from_request(request)
    req_low = re.sub(r"https?://\S+", " ", request.lower())
    ws_signals = _detect_workspace_signals(workspace)

    # Classify requested intent domains (strictly defensive AppSec, QA, Perf, DevSecOps)
    want_perf = any(k in req_low for k in ("perf", "speed", "vital", "lcp", "fcp", "cls", "slow", "lighthouse", "bundle"))
    want_browser = any(k in req_low for k in ("browser", "cdp", "devtools", "cookie", "console", "screenshot", "dom", "qa"))
    want_crawl = any(k in req_low for k in ("crawl", "sitemap", "link", "routes", "pages"))
    want_dns_tls = any(k in req_low for k in ("dns", "nslookup", "tls", "ssl", "cert", "https", "domain", "hsts"))
    want_web_sec = any(k in req_low for k in ("header", "cors", "csp", "security", "audit", "hardening", "harden", "patch", "vulnerab", "appsec", "owasp", "zap"))
    want_api = any(k in req_low for k in ("api", "graphql", "openapi", "swagger", "rate limit", "contract", "endpoint"))
    want_code = any(k in req_low for k in ("code", "sast", "repo", "source", "secret", "gitleaks", "semgrep", "bandit"))
    want_deps = any(k in req_low for k in ("cve", "osv", "dep", "sbom", "supply chain", "lockfile", "package", "trivy", "grype"))
    want_iac = any(k in req_low for k in ("docker", "hadolint", "iac", "checkov", "ci", "workflow", "container", "k8s", "terraform"))
    want_deep = any(k in req_low for k in ("deep", "full", "pro", "thorough", "comprehensive", "zap", "testssl", "semgrep"))

    # Default smart selection when user gives a broad request with a target or workspace
    if not any([want_perf, want_browser, want_crawl, want_dns_tls, want_web_sec, want_api, want_code, want_deps, want_iac]):
        if resolved_target:
            want_web_sec = True
            want_dns_tls = True
            want_crawl = True
        if ws_signals["has_code"] or ws_signals["has_lockfile"] or ws_signals["has_dockerfile"]:
            want_code = ws_signals["has_code"]
            want_deps = ws_signals["has_lockfile"]
            want_iac = ws_signals["has_dockerfile"] or ws_signals["has_iac"]

    selected: List[Tuple[str, str, Dict[str, Any]]] = []
    added: Set[str] = set()

    def _add_state(tool: str, reason: str, args: Optional[Dict[str, Any]] = None) -> None:
        if tool in added:
            return
        added.add(tool)
        selected.append((tool, reason, args or {}))

    # 1. Web / Domain States (only when a target URL is provided)
    if resolved_target:
        if want_dns_tls or want_web_sec:
            _add_state("nslookup", "Inspect DNS records, CAA, SPF/DMARC & dangling CNAMEs", {"target": resolved_target})
            _add_state("tls-audit", "Verify TLS protocol, cipher, cert expiry, HTTP->HTTPS & HSTS", {"target": resolved_target})
            _add_state("port-audit", "Check HTTP port 80 redirect vs HTTPS port 443", {"target": resolved_target})
        if want_web_sec or want_api:
            _add_state("headers-cors", "Audit CSP, HSTS, XFO, XCTO, Referrer/Permissions-Policy & CORS", {"target": resolved_target})
        if want_web_sec:
            _add_state("dir-probe", "Check sensitive paths (/.env, /.git, security.txt) with SPA filtering", {"target": resolved_target})
            _add_state("secrets-scan", "Scan public HTML/JS bundles for accidental secret exposure", {"target": resolved_target})
            _add_state("tech-fingerprint", "Audit server/framework version disclosure headers", {"target": resolved_target})
        if want_api:
            _add_state("graphql-openapi", "Check exposed OpenAPI/Swagger specs & GraphQL introspection", {"target": resolved_target})
            _add_state("rate-limit", "Check RateLimit headers & HTTP OPTIONS Allow methods", {"target": resolved_target})
            _add_state("auth-session", "Audit Set-Cookie flags, CSRF form fields & Cache-Control", {"target": resolved_target})
            if schema:
                _add_state("schemathesis", "Validate live API responses against OpenAPI/GraphQL schema", {"schema": schema, "base_url": resolved_target})
        if want_crawl or want_perf or want_browser:
            _add_state("crawl", "Map application routes, internal connections & broken links", {"target": resolved_target, "max_pages": 12})
        if want_browser:
            _add_state("cdp", "Inspect rendered DOM, network waterfall, cookies & console via Chromium CDP", {"target": resolved_target})
        if want_perf:
            _add_state("perf", "Measure Core Web Vitals (TTFB, FCP, LCP, CLS) & asset budgets via CDP", {"target": resolved_target})
        if want_deep and want_dns_tls:
            _add_state("testssl", "Run deep TLS cipher & protocol configuration audit via testssl.sh", {"target": resolved_target})
        if want_deep and ("zap" in req_low or "owasp" in req_low or want_web_sec):
            _add_state("zap-baseline", "Run OWASP ZAP headless passive baseline DAST audit", {"target": resolved_target})

    # 2. Local Workspace Code / Supply-Chain / IaC States
    if want_code:
        _add_state("sast", "Static source code security scan across Python/JS/TS/Rust/Go", {"workspace": workspace})
        _add_state("gitleaks", "Scan repository/workspace for leaked credentials & keys", {"workspace": workspace})
        if ws_signals["has_code"] or "bandit" in req_low or "eco" in req_low:
            _add_state("eco-audit", "Run ecosystem-native security linters (Bandit / cargo-audit / npm audit)", {"workspace": workspace})
        if "semgrep" in req_low or want_deep:
            _add_state("semgrep", "Run AST-based OWASP Top 10 SAST analysis via Semgrep", {"workspace": workspace})

    if want_deps:
        _add_state("osv-scan", "Query live OSV.dev API for CVEs across pinned dependencies", {"workspace": workspace})
        if "sbom" in req_low or "supply" in req_low or "grype" in req_low or want_deep:
            _add_state("sbom", "Generate CycloneDX SBOM via Syft and match CVEs", {"workspace": workspace})
        if "trivy" in req_low or want_deep:
            _add_state("trivy", "Scan filesystem dependencies, IaC & secrets via Trivy", {"workspace": workspace})

    if want_iac:
        if ws_signals["has_dockerfile"] or "docker" in req_low or "hadolint" in req_low:
            _add_state("hadolint", "Lint Dockerfiles for root users, unpinned packages & security hygiene", {"workspace": workspace})
        _add_state("checkov", "Audit IaC & CI/CD configurations against CIS security policies", {"workspace": workspace})
        if "trivy" in req_low or want_deep:
            _add_state("trivy", "Scan container & IaC configs for misconfigurations via Trivy", {"workspace": workspace})

    # Always finish with the consolidated severity-ranked remediation report
    _add_state("report", "Aggregate all completed state outputs into prioritized security_report.md", {"in_dir": out_dir})

    # Build explicit nodes + sequential edges + conditional dynamic transition rules
    states: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []

    for idx, (tool, reason, tool_args) in enumerate(selected):
        next_ids = [selected[idx + 1][0]] if idx + 1 < len(selected) else []
        deps = [selected[idx - 1][0]] if idx > 0 else []
        req_bins = required_binaries_for_tool(tool)
        states.append(
            {
                "id": tool,
                "tool": tool,
                "reason": reason,
                "args": tool_args,
                "requires_binaries": req_bins,
                "installed_now": is_tool_installed(tool),
                "status": "pending",
                "depends_on": deps,
                "next": next_ids,
                "elapsed_ms": 0,
                "findings_count": 0,
                "lazy_installed": False,
                "error": None,
            }
        )
        if next_ids:
            edges.append({"from": tool, "to": next_ids[0], "condition": "always"})

    # Add conditional adaptive edges that can dynamically activate extra defensive states at runtime
    conditional_edges: List[Dict[str, Any]] = []
    if resolved_target:
        if "tls-audit" in added and "testssl" not in added:
            conditional_edges.append(
                {
                    "from": "tls-audit",
                    "to": "testssl",
                    "condition": "if_findings_gt_0",
                    "reason": "Escalate to deep testssl.sh audit only if tls-audit flags a TLS issue",
                    "args": {"target": resolved_target},
                }
            )
        if "crawl" in added and "auth-session" not in added:
            conditional_edges.append(
                {
                    "from": "crawl",
                    "to": "auth-session",
                    "condition": "if_forms_or_auth_detected",
                    "reason": "Audit cookie/CSRF hygiene only if crawler detects forms or login routes",
                    "args": {"target": resolved_target},
                }
            )

    return {
        "schema_version": "1.0",
        "created_at_utc": utc_now(),
        "updated_at_utc": utc_now(),
        "request": request,
        "target": resolved_target or os.path.abspath(workspace),
        "target_url": resolved_target,
        "workspace": os.path.abspath(workspace),
        "out_dir": out_dir,
        "current_state": "init",
        "status": "planned",
        "workspace_signals": ws_signals,
        "states": states,
        "edges": edges,
        "conditional_edges": conditional_edges,
        "history": [],
    }


def save_state_graph(graph: Dict[str, Any], path: str) -> str:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    graph["updated_at_utc"] = utc_now()
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(graph, f, indent=2)
        f.write("\n")
    os.replace(tmp, path)
    return path


def load_state_graph(path: str) -> Dict[str, Any]:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _build_cli_argv_for_state(state: Dict[str, Any], out_dir: str) -> List[str]:
    tool = state["tool"]
    a = state.get("args") or {}
    if tool == "report":
        return ["report", "-i", a.get("in_dir", out_dir)]
    if tool == "crawl":
        argv = ["crawl", a["target"], "-o", out_dir]
        if "max_pages" in a:
            argv += ["--max-pages", str(a["max_pages"])]
        return argv
    if tool == "schemathesis":
        argv = ["schemathesis", a["schema"], "-o", out_dir]
        if a.get("base_url"):
            argv += ["--base-url", a["base_url"]]
        return argv
    if "target" in a:
        return [tool, a["target"], "-o", out_dir]
    if "workspace" in a:
        return [tool, a["workspace"], "-o", out_dir]
    return [tool, "-o", out_dir]


def _should_trigger_conditional_edge(edge: Dict[str, Any], out_dir: str, tool_id: str) -> bool:
    cond = edge.get("condition", "")
    json_stem = "sitemap" if tool_id == "crawl" else tool_id.replace("-", "_")
    report_path = os.path.join(out_dir, f"{json_stem}.json")
    if not os.path.isfile(report_path):
        return False
    try:
        with open(report_path, encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return False

    if cond == "if_findings_gt_0":
        return len(data.get("findings") or []) > 0
    if cond == "if_forms_or_auth_detected":
        for page in data.get("pages") or []:
            p = str(page.get("path", "")).lower()
            if any(k in p for k in ("login", "signin", "auth", "account", "register", "checkout")):
                return True
        return False
    return False


def run_state_graph(
    graph_path: str,
    lazy_install: bool = True,
    out_dir_override: Optional[str] = None,
    tool_executor: Optional[Callable[[List[str]], int]] = None,
    lazy_installer: Callable[[str], Dict[str, Any]] = ensure_tool_installed,
) -> Dict[str, Any]:
    """Execute a saved `state_graph.json` step-by-step, lazy-loading missing tools on demand."""
    graph = load_state_graph(graph_path)
    out_dir = out_dir_override or graph.get("out_dir") or "strawberry_audit"
    graph["out_dir"] = out_dir
    graph["status"] = "running"
    os.makedirs(out_dir, exist_ok=True)
    save_state_graph(graph, graph_path)

    if tool_executor is None:
        from strawberry.cli import main as cli_main

        tool_executor = cli_main

    idx = 0
    while idx < len(graph["states"]):
        st = graph["states"][idx]
        tool = st["tool"]
        if st.get("status") == "done":
            idx += 1
            continue

        graph["current_state"] = st["id"]

        # 1. Lazy-install required external defensive binary only when entering this state
        if lazy_install and st.get("requires_binaries"):
            st["status"] = "installing"
            save_state_graph(graph, graph_path)
            inst = lazy_installer(tool)
            st["installed_now"] = bool(inst.get("installed"))
            st["lazy_installed"] = bool(inst.get("installed") and not inst.get("already_installed"))
            if not inst.get("installed"):
                st["status"] = "failed"
                st["error"] = f"lazy-install failed: {inst.get('error')}"
                graph["history"].append(
                    {"ts_utc": utc_now(), "state": st["id"], "event": "install_failed", "error": st["error"]}
                )
                save_state_graph(graph, graph_path)
                idx += 1
                continue
            if st["lazy_installed"]:
                graph["history"].append(
                    {"ts_utc": utc_now(), "state": st["id"], "event": "lazy_installed", "elapsed_ms": inst.get("elapsed_ms", 0)}
                )

        # 2. Execute state tool
        st["status"] = "running"
        save_state_graph(graph, graph_path)
        t0 = time.monotonic()
        argv = _build_cli_argv_for_state(st, out_dir)
        try:
            rc = int(tool_executor(argv))
            st["elapsed_ms"] = int((time.monotonic() - t0) * 1000)
            st["status"] = "done" if rc == 0 else "failed"
            if rc != 0:
                st["error"] = f"tool exited with code {rc}"
        except Exception as e:
            st["elapsed_ms"] = int((time.monotonic() - t0) * 1000)
            st["status"] = "failed"
            st["error"] = str(e)

        # Capture findings count from output JSON if written
        stem = "security_report" if tool == "report" else ("sitemap" if tool == "crawl" else tool.replace("-", "_"))
        out_json = os.path.join(out_dir, f"{stem}.json")
        if os.path.isfile(out_json):
            try:
                with open(out_json, encoding="utf-8") as f:
                    st["findings_count"] = len((json.load(f)).get("findings") or [])
            except Exception:
                pass

        graph["history"].append(
            {
                "ts_utc": utc_now(),
                "state": st["id"],
                "event": st["status"],
                "elapsed_ms": st["elapsed_ms"],
                "lazy_installed": st["lazy_installed"],
                "findings_count": st["findings_count"],
            }
        )

        # 3. Evaluate conditional dynamic edges from this state (inserting before `report`)
        existing_ids = {s["id"] for s in graph["states"]}
        for cedge in list(graph.get("conditional_edges") or []):
            if cedge.get("from") == st["id"] and cedge.get("to") not in existing_ids:
                if _should_trigger_conditional_edge(cedge, out_dir, st["id"]):
                    next_tool = cedge["to"]
                    new_node = {
                        "id": next_tool,
                        "tool": next_tool,
                        "reason": cedge.get("reason", "Conditionally activated"),
                        "args": cedge.get("args", {}),
                        "requires_binaries": required_binaries_for_tool(next_tool),
                        "installed_now": is_tool_installed(next_tool),
                        "status": "pending",
                        "depends_on": [st["id"]],
                        "next": ["report"],
                        "elapsed_ms": 0,
                        "findings_count": 0,
                        "lazy_installed": False,
                        "error": None,
                    }
                    # Insert right before `report` so final report aggregates it too
                    insert_pos = len(graph["states"]) - 1 if graph["states"][-1]["id"] == "report" else len(graph["states"])
                    graph["states"].insert(insert_pos, new_node)
                    graph["edges"].append({"from": st["id"], "to": next_tool, "condition": cedge["condition"]})
                    graph["history"].append(
                        {"ts_utc": utc_now(), "state": next_tool, "event": "dynamically_activated", "from": st["id"]}
                    )
                    existing_ids.add(next_tool)

        save_state_graph(graph, graph_path)
        idx += 1

    graph["current_state"] = "completed"
    graph["status"] = "completed"
    save_state_graph(graph, graph_path)
    return graph


def render_state_graph_terminal(graph: Dict[str, Any]) -> str:
    lines = [
        f"STRAWBERRY STATE GRAPH — {graph['status'].upper()} ({len(graph['states'])} selected states)",
        f"Request : {graph['request']}",
        f"Target  : {graph['target']}",
        "",
    ]
    for i, st in enumerate(graph["states"], start=1):
        status = st["status"]
        icon = {"done": "✓", "running": "▶", "installing": "↓", "failed": "✗", "skipped": "–"}.get(status, "○")
        lazy_tag = " [lazy-installed]" if st.get("lazy_installed") else (
            " [needs lazy-load]" if st.get("requires_binaries") and not st.get("installed_now") else ""
        )
        time_tag = f" ({st['elapsed_ms']}ms)" if st.get("elapsed_ms") else ""
        lines.append(f"  {i:>2}. {icon} {st['id']:<16} [{status:<7}]{time_tag}{lazy_tag} — {st['reason']}")
    if graph.get("conditional_edges"):
        lines.append("")
        lines.append("Conditional Transitions:")
        for ce in graph["conditional_edges"]:
            lines.append(f"  • {ce['from']} --({ce['condition']})--> {ce['to']} : {ce['reason']}")
    return "\n".join(lines) + "\n"
