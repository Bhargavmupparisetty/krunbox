"""Unit tests for the JSON state-graph planner/runner and defensive lazy tool loader."""

from __future__ import annotations

import json
import os
import tempfile
import unittest

from strawberry.cli import build_parser
from strawberry.tools.lazy_loader import (
    DEFENSIVE_TOOL_REGISTRY,
    ensure_tool_installed,
    is_tool_installed,
    list_lazy_tool_status,
)
from strawberry.tools.state_graph import (
    load_state_graph,
    plan_state_graph,
    render_state_graph_terminal,
    run_state_graph,
    save_state_graph,
)


class StateGraphAndLazyLoaderTest(unittest.TestCase):
    def test_plan_selects_only_relevant_tools_per_user_request(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Performance-only request should NOT select Docker/SAST/DNS tools!
            g_perf = plan_state_graph(
                "Check site speed and Core Web Vitals for https://mathematica.vercel.app",
                workspace=tmp,
            )
            ids_perf = [s["id"] for s in g_perf["states"]]
            self.assertEqual(ids_perf, ["crawl", "perf", "report"])
            self.assertEqual(g_perf["target_url"], "https://mathematica.vercel.app")

            # 2. Docker / IaC request should select only container/IaC tools + report
            with open(os.path.join(tmp, "Dockerfile"), "w", encoding="utf-8") as f:
                f.write("FROM alpine:3.25\n")
            g_docker = plan_state_graph("Audit my Dockerfile and CI configs", workspace=tmp)
            ids_docker = [s["id"] for s in g_docker["states"]]
            self.assertIn("hadolint", ids_docker)
            self.assertIn("checkov", ids_docker)
            self.assertNotIn("nslookup", ids_docker)
            self.assertNotIn("perf", ids_docker)

            # 3. Code & secrets request selects code tools only
            g_code = plan_state_graph("Scan my source code and git history for secrets", workspace=tmp)
            ids_code = [s["id"] for s in g_code["states"]]
            self.assertIn("sast", ids_code)
            self.assertIn("gitleaks", ids_code)
            self.assertNotIn("hadolint", ids_code)

    def test_run_graph_lazy_installs_missing_tools_and_triggers_conditional_edges(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "out")
            graph_path = os.path.join(out_dir, "state_graph.json")
            graph = plan_state_graph(
                "Check DNS and TLS certificates for https://mathematica.vercel.app",
                workspace=tmp,
                out_dir=out_dir,
            )
            # Mark a fake binary requirement on `tls-audit` to verify lazy-install hook fires
            for st in graph["states"]:
                if st["id"] == "tls-audit":
                    st["requires_binaries"] = ["testssl.sh"]
            save_state_graph(graph, graph_path)

            executed = []
            installed_calls = []

            def fake_installer(tool: str) -> dict:
                installed_calls.append(tool)
                return {"tool": tool, "already_installed": False, "installed": True, "elapsed_ms": 42, "error": None}

            def fake_exec(argv: list) -> int:
                executed.append(argv[0])
                # Simulate tls-audit finding 1 issue -> should dynamically activate conditional edge `testssl`!
                if argv[0] == "tls-audit":
                    os.makedirs(out_dir, exist_ok=True)
                    with open(os.path.join(out_dir, "tls_audit.json"), "w", encoding="utf-8") as f:
                        json.dump({"findings": [{"severity": "high", "title": "Expired cert"}]}, f)
                return 0

            final = run_state_graph(
                graph_path,
                lazy_install=True,
                tool_executor=fake_exec,
                lazy_installer=fake_installer,
            )
            self.assertEqual(final["status"], "completed")
            self.assertIn("tls-audit", installed_calls)
            # Conditional edge dynamically inserted `testssl` before `report`!
            self.assertIn("testssl", executed)
            self.assertLess(executed.index("testssl"), executed.index("report"))

            reloaded = load_state_graph(graph_path)
            self.assertEqual(reloaded["current_state"], "completed")
            self.assertTrue(any(h["event"] == "dynamically_activated" and h["state"] == "testssl" for h in reloaded["history"]))
            self.assertIn("STRAWBERRY STATE GRAPH", render_state_graph_terminal(reloaded))

    def test_lazy_loader_only_allows_defensive_registry_and_checks_presence(self) -> None:
        self.assertTrue(is_tool_installed("nslookup"))  # pure-Python tool needs no binary
        self.assertFalse(is_tool_installed("hadolint", which_fn=lambda _: None))
        self.assertTrue(is_tool_installed("hadolint", which_fn=lambda b: f"/usr/local/bin/{b}"))

        # Unknown / non-registry tools must be rejected cleanly
        bad = ensure_tool_installed("nonexistent-tool", which_fn=lambda _: None)
        self.assertFalse(bad["installed"])
        self.assertIn("not in the approved defensive", bad["error"])

        # Approved defensive tool invokes its install command when absent
        ran_cmds = []
        ok = ensure_tool_installed(
            "hadolint",
            which_fn=lambda _: None,
            shell_runner=lambda cmd, t: (ran_cmds.append(cmd) or 0, "ok", ""),
        )
        self.assertTrue(ok["installed"])
        self.assertFalse(ok["already_installed"])
        self.assertEqual(len(ran_cmds), 1)
        self.assertGreaterEqual(len(list_lazy_tool_status()), len(DEFENSIVE_TOOL_REGISTRY))

    def test_cli_parses_plan_run_graph_smart_and_install(self) -> None:
        p = build_parser()
        self.assertEqual(p.parse_args(["plan", "check speed"]).tool, "plan")
        self.assertEqual(p.parse_args(["run-graph", "state_graph.json"]).tool, "run-graph")
        self.assertEqual(p.parse_args(["smart", "audit docker"]).tool, "smart")
        self.assertEqual(p.parse_args(["install", "list"]).tool, "install")


if __name__ == "__main__":
    unittest.main()
