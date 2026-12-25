use std::fs;
use std::path::PathBuf;

use anyhow::Result;
use krunbox_proto::{DEFAULT_EXEC_TIMEOUT_SECS, DEFAULT_READ_MAX_BYTES, MAX_EXEC_TIMEOUT_SECS};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::audit::{launch_watch_terminal, AuditEventKind, AuditWriter};
use crate::cli::McpArgs;
use crate::config::KrunboxPaths;
use crate::dashboard::{extract_strawberry_markers, DashboardState};
use crate::vm::browser::{browse_open, install_chromium, BrowserLink};
use crate::vm::manager::{next_session_id, VmSession};
use crate::vm::snapshot::{list_snapshots, save_snapshot, snapshot_rootfs_dir};
use crate::vm::sync::build_sync_tar_gz;

const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i64,
    message: String,
}

impl JsonRpcResponse {
    fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    fn err(id: Value, code: i64, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

/// Stateful MCP server managing a single hardware-isolated microVM OS session,
/// stateful headless browser links, OS snapshots, and live observability events.
struct McpServer {
    paths: KrunboxPaths,
    host_root: PathBuf,
    vcpus: u8,
    ram_mib: u32,
    initial_snapshot: Option<String>,
    verbose: bool,
    open_terminal: bool,
    terminal_opened: bool,
    audit: AuditWriter,
    dashboard: DashboardState,
    last_browser_links: Vec<BrowserLink>,
    session: Option<VmSession>,
}

impl McpServer {
    fn new(paths: KrunboxPaths, host_root: PathBuf, spec: &McpArgs, verbose: bool) -> Self {
        let session_id = next_session_id();
        let audit = AuditWriter::new(paths.live_events_path(), session_id, verbose);
        audit.emit(AuditEventKind::SessionStarted {
            vcpus: spec.vcpus,
            ram_mib: spec.ram_mib,
            host_root: host_root.display().to_string(),
        });
        let mut dashboard =
            DashboardState::resume_or_new(&paths.dashboard_state_path(), spec.vcpus, spec.ram_mib);
        dashboard.save(&paths.dashboard_state_path());
        Self {
            paths,
            host_root,
            vcpus: spec.vcpus,
            ram_mib: spec.ram_mib,
            initial_snapshot: spec.snapshot.clone(),
            verbose,
            open_terminal: spec.open_terminal,
            terminal_opened: false,
            audit,
            dashboard,
            last_browser_links: Vec::new(),
            session: None,
        }
    }

    fn log(&self, msg: &str) {
        if self.verbose {
            eprintln!("[krunbox mcp] {}", msg);
        }
    }

    async fn ensure_vm(&mut self) -> Result<&VmSession> {
        if self.session.is_none() {
            self.log(&format!(
                "booting microVM ({} vCPU, {} MiB RAM)...",
                self.vcpus, self.ram_mib
            ));
            self.audit.emit(AuditEventKind::VmBooting {
                vcpus: self.vcpus,
                ram_mib: self.ram_mib,
            });
            let session = if let Some(snap_name) = &self.initial_snapshot {
                let snap_rootfs = snapshot_rootfs_dir(&self.paths, snap_name)?;
                VmSession::spawn_from_rootfs(
                    &self.paths,
                    &snap_rootfs,
                    self.vcpus,
                    self.ram_mib,
                    self.verbose,
                )
                .await?
            } else {
                VmSession::spawn(&self.paths, self.vcpus, self.ram_mib, self.verbose).await?
            };
            self.log("microVM guest agent ready over vsock");
            self.audit.emit(AuditEventKind::VmReady {
                vm_session_id: session.session_id.clone(),
            });
            self.dashboard.vm_session_id = session.session_id.clone();
            self.dashboard.last_action = "MicroVM online (AF_VSOCK:5000)".to_string();
            self.dashboard.save(&self.paths.dashboard_state_path());
            self.session = Some(session);
        }
        Ok(self.session.as_ref().expect("session initialized above"))
    }

    async fn reset_vm(&mut self, from_snapshot: Option<&str>) -> Result<()> {
        if from_snapshot.is_none() {
            self.audit.emit(AuditEventKind::VmResetStart);
        }
        if let Some(mut old) = self.session.take() {
            self.log("shutting down previous microVM session");
            old.shutdown();
        }
        self.last_browser_links.clear();

        let fresh = if let Some(snap_name) = from_snapshot {
            let snap_rootfs = snapshot_rootfs_dir(&self.paths, snap_name)?;
            VmSession::spawn_from_rootfs(
                &self.paths,
                &snap_rootfs,
                self.vcpus,
                self.ram_mib,
                self.verbose,
            )
            .await?
        } else {
            VmSession::spawn(&self.paths, self.vcpus, self.ram_mib, self.verbose).await?
        };
        self.audit.emit(AuditEventKind::VmReady {
            vm_session_id: fresh.session_id.clone(),
        });
        self.session = Some(fresh);

        if let Some(snap_name) = from_snapshot {
            self.audit.emit(AuditEventKind::SnapshotRestored {
                name: snap_name.to_string(),
            });
        } else {
            self.audit.emit(AuditEventKind::VmResetDone);
        }
        Ok(())
    }

    fn shutdown(&mut self) {
        if let Some(mut session) = self.session.take() {
            self.log("cleaning up microVM worker and ephemeral rootfs");
            session.shutdown();
        }
        self.dashboard.session_active = false;
        self.dashboard.last_action = "Session ended".to_string();
        self.dashboard.save(&self.paths.dashboard_state_path());
        self.audit.emit(AuditEventKind::SessionEnded);
    }

    async fn handle_request(&mut self, req: JsonRpcRequest) -> Option<JsonRpcResponse> {
        let id = req.id?;

        self.log(&format!("<- method={}", req.method));

        let resp = match req.method.as_str() {
            "initialize" => {
                let proto = req
                    .params
                    .get("protocolVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or(DEFAULT_PROTOCOL_VERSION);
                JsonRpcResponse::ok(
                    id,
                    json!({
                        "protocolVersion": proto,
                        "capabilities": {
                            "tools": {}
                        },
                        "serverInfo": {
                            "name": "krunbox",
                            "version": env!("CARGO_PKG_VERSION")
                        }
                    }),
                )
            }
            "ping" => JsonRpcResponse::ok(id, json!({})),
            "tools/list" => JsonRpcResponse::ok(id, json!({ "tools": tool_definitions() })),
            "tools/call" => self.handle_tool_call(id, &req.params).await,
            other => JsonRpcResponse::err(id, -32601, format!("Method not found: {}", other)),
        };

        Some(resp)
    }

    async fn handle_tool_call(&mut self, id: Value, params: &Value) -> JsonRpcResponse {
        let Some(name) = params.get("name").and_then(|v| v.as_str()) else {
            return JsonRpcResponse::err(id, -32602, "Missing tool `name` parameter");
        };
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        self.log(&format!("calling tool `{}`", name));

        // Open the live watch terminal on the first actual tool invocation so idle MCP
        // discovery (`initialize` / `tools/list`) never spawns unwanted terminal windows.
        if self.open_terminal && !self.terminal_opened {
            self.terminal_opened = true;
            launch_watch_terminal(&self.paths.data_dir, self.verbose);
        }

        let outcome = match name {
            "sandbox_sync_in" => self.tool_sync_in(&args).await,
            "sandbox_exec" => self.tool_exec(&args).await,
            "sandbox_read_file" => self.tool_read_file(&args).await,
            "sandbox_write_file" => self.tool_write_file(&args).await,
            "sandbox_list_dir" => self.tool_list_dir(&args).await,
            "sandbox_search" => self.tool_search(&args).await,
            "sandbox_bg_start" => self.tool_bg_start(&args).await,
            "sandbox_bg_logs" => self.tool_bg_logs(&args).await,
            "sandbox_bg_stop" => self.tool_bg_stop(&args).await,
            "sandbox_browse" => self.tool_browse(&args).await,
            "sandbox_snapshot_save" => self.tool_snapshot_save(&args).await,
            "sandbox_snapshot_restore" => self.tool_snapshot_restore(&args).await,
            "sandbox_snapshot_list" => self.tool_snapshot_list().await,
            "sandbox_diff" => self.tool_diff().await,
            "sandbox_reset" => self.tool_reset().await,
            _ => return JsonRpcResponse::err(id, -32602, format!("Unknown tool: {}", name)),
        };

        match outcome {
            Ok(text) => JsonRpcResponse::ok(
                id,
                json!({
                    "content": [{ "type": "text", "text": text }],
                    "isError": false
                }),
            ),
            Err(e) => {
                self.audit.emit(AuditEventKind::ToolError {
                    tool: name.to_string(),
                    message: e.to_string(),
                });
                JsonRpcResponse::ok(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": format!("Error: {}", e) }],
                        "isError": true
                    }),
                )
            }
        }
    }

    async fn tool_sync_in(&mut self, args: &Value) -> Result<String> {
        let paths: Vec<String> = args
            .get("paths")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .filter(|v: &Vec<String>| !v.is_empty())
            .unwrap_or_else(|| vec![".".to_string()]);

        let exclude: Vec<String> = args
            .get("exclude")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        self.audit.emit(AuditEventKind::SyncInStart {
            paths: paths.clone(),
            exclude: exclude.clone(),
        });

        let archive = build_sync_tar_gz(&self.host_root, &paths, &exclude)?;
        let session = self.ensure_vm().await?;
        let mut client = session.connect().await?;
        let res = client.sync_in(&archive.bytes, true, true).await?;

        self.audit.emit(AuditEventKind::SyncInDone {
            files_synced: res.files_extracted,
            host_excluded: archive.files_excluded,
            guest_excluded: res.skipped_excluded,
            archive_bytes: archive.bytes.len(),
            baseline_commit: res.baseline_commit.clone(),
        });

        Ok(serde_json::to_string_pretty(&json!({
            "files_synced": res.files_extracted,
            "host_files_excluded": archive.files_excluded,
            "guest_files_excluded": res.skipped_excluded,
            "archive_bytes": archive.bytes.len(),
            "baseline_commit": res.baseline_commit,
            "workspace": "/workspace"
        }))?)
    }

    async fn tool_exec(&mut self, args: &Value) -> Result<String> {
        let command = args
            .get("command")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("missing required string parameter `command`"))?;

        let timeout_secs = args
            .get("timeout_secs")
            .and_then(|v| v.as_u64())
            .unwrap_or(DEFAULT_EXEC_TIMEOUT_SECS)
            .clamp(1, MAX_EXEC_TIMEOUT_SECS);

        self.audit.emit(AuditEventKind::ExecStart {
            command: command.to_string(),
            timeout_secs,
        });

        let session = self.ensure_vm().await?;
        let mut client = session.connect().await?;
        let res = client.exec(command, timeout_secs).await?;

        let (clean_stdout, dash_events) = extract_strawberry_markers(&res.stdout);
        self.dashboard.total_commands += 1;
        if dash_events.is_empty() {
            let short_cmd: String = command.chars().take(60).collect();
            self.dashboard.last_action = format!("$ {} (exit {})", short_cmd, res.exit_code);
        } else {
            for ev in dash_events {
                self.dashboard.apply_strawberry_event(ev);
            }
        }
        self.dashboard.save(&self.paths.dashboard_state_path());

        self.audit.emit(AuditEventKind::ExecDone {
            command: command.to_string(),
            exit_code: res.exit_code,
            stdout: clean_stdout.clone(),
            stderr: res.stderr.clone(),
            duration_ms: res.duration_ms,
            timed_out: res.timed_out,
        });

        Ok(serde_json::to_string_pretty(&json!({
            "exit_code": res.exit_code,
            "stdout": clean_stdout,
            "stderr": res.stderr,
            "duration_ms": res.duration_ms,
            "timed_out": res.timed_out
        }))?)
    }

    async fn tool_read_file(&mut self, args: &Value) -> Result<String> {
        let path = args
            .get("path")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("missing required string parameter `path`"))?;

        let max_bytes = args
            .get("max_bytes")
            .and_then(|v| v.as_u64())
            .map(|n| n as usize)
            .unwrap_or(DEFAULT_READ_MAX_BYTES);

        let session = self.ensure_vm().await?;
        let mut client = session.connect().await?;
        let res = client.read_file(path, max_bytes).await?;

        self.audit.emit(AuditEventKind::ReadFile {
            path: res.path.clone(),
            bytes_read: res.bytes_read,
            total_bytes: res.total_bytes,
            truncated: res.truncated,
            is_binary: res.is_binary,
        });

        Ok(serde_json::to_string_pretty(&json!({
            "path": res.path,
            "content": res.content,
            "bytes_read": res.bytes_read,
            "total_bytes": res.total_bytes,
            "truncated": res.truncated,
            "is_binary": res.is_binary
        }))?)
    }

    async fn tool_write_file(&mut self, args: &Value) -> Result<String> {
        let path = args
            .get("path")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("missing required string parameter `path`"))?;
        let content = args
            .get("content")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("missing required string parameter `content`"))?;
        let create_dirs = args
            .get("create_dirs")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);

        let session = self.ensure_vm().await?;
        let mut client = session.connect().await?;
        let (written_path, bytes_written) = client.write_file(path, content, create_dirs).await?;

        self.audit.emit(AuditEventKind::WriteFile {
            path: written_path.clone(),
            bytes_written,
        });

        Ok(serde_json::to_string_pretty(&json!({
            "path": written_path,
            "bytes_written": bytes_written
        }))?)
    }

    async fn tool_list_dir(&mut self, args: &Value) -> Result<String> {
        let path = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
        let max_depth = args
            .get("max_depth")
            .and_then(|v| v.as_u64())
            .map(|n| n as usize)
            .unwrap_or(2);

        let session = self.ensure_vm().await?;
        let mut client = session.connect().await?;
        let (dir_path, entries, truncated) = client.list_dir(path, max_depth).await?;

        self.audit.emit(AuditEventKind::ListDir {
            path: dir_path.clone(),
            entry_count: entries.len(),
        });

        Ok(serde_json::to_string_pretty(&json!({
            "path": dir_path,
            "entries": entries,
            "truncated": truncated
        }))?)
    }

    async fn tool_search(&mut self, args: &Value) -> Result<String> {
        let query = args
            .get("query")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("missing required string parameter `query`"))?;
        let path = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
        let max_results = args
            .get("max_results")
            .and_then(|v| v.as_u64())
            .map(|n| n as usize)
            .unwrap_or(50);

        let session = self.ensure_vm().await?;
        let mut client = session.connect().await?;
        let (matches, truncated) = client.search(query, path, max_results).await?;

        self.audit.emit(AuditEventKind::Search {
            query: query.to_string(),
            match_count: matches.len(),
        });

        Ok(serde_json::to_string_pretty(&json!({
            "query": query,
            "matches": matches,
            "truncated": truncated
        }))?)
    }

    async fn tool_bg_start(&mut self, args: &Value) -> Result<String> {
        let command = args
            .get("command")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("missing required string parameter `command`"))?;

        let session = self.ensure_vm().await?;
        let mut client = session.connect().await?;
        let (process_id, pid) = client.bg_start(command).await?;

        self.audit.emit(AuditEventKind::BgStart {
            process_id: process_id.clone(),
            pid,
            command: command.to_string(),
        });

        Ok(serde_json::to_string_pretty(&json!({
            "process_id": process_id,
            "pid": pid
        }))?)
    }

    async fn tool_bg_logs(&mut self, args: &Value) -> Result<String> {
        let process_id = args
            .get("process_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("missing required string parameter `process_id`"))?;
        let tail_lines = args
            .get("tail_lines")
            .and_then(|v| v.as_u64())
            .map(|n| n as usize)
            .unwrap_or(80);

        let session = self.ensure_vm().await?;
        let mut client = session.connect().await?;
        let res = client.bg_logs(process_id, tail_lines).await?;

        self.audit.emit(AuditEventKind::BgLogs {
            process_id: res.process_id.clone(),
            running: res.running,
            exit_code: res.exit_code,
            logs: res.logs.clone(),
        });

        Ok(serde_json::to_string_pretty(&json!({
            "process_id": res.process_id,
            "running": res.running,
            "exit_code": res.exit_code,
            "logs": res.logs
        }))?)
    }

    async fn tool_bg_stop(&mut self, args: &Value) -> Result<String> {
        let process_id = args
            .get("process_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("missing required string parameter `process_id`"))?;

        let session = self.ensure_vm().await?;
        let mut client = session.connect().await?;
        let stopped = client.bg_stop(process_id).await?;

        self.audit.emit(AuditEventKind::BgStop {
            process_id: process_id.to_string(),
        });

        Ok(serde_json::to_string_pretty(&json!({
            "process_id": process_id,
            "stopped": stopped
        }))?)
    }

    async fn tool_browse(&mut self, args: &Value) -> Result<String> {
        let action = args
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("open");
        let timeout_secs = args
            .get("timeout_secs")
            .and_then(|v| v.as_u64())
            .unwrap_or(30);
        let save_text_to = args.get("save_text_to").and_then(|v| v.as_str());
        let save_screenshot_to = args.get("save_screenshot_to").and_then(|v| v.as_str());

        if action == "install_browser" {
            let session = self.ensure_vm().await?;
            let mut client = session.connect().await?;
            let version = install_chromium(&mut client).await?;
            self.audit.emit(AuditEventKind::BrowserAction {
                action: "install".to_string(),
                url: "apk://chromium".to_string(),
                engine: "chromium-headless".to_string(),
                status_code: 200,
                title: "Headless Chromium Installed".to_string(),
                text_preview: version.clone(),
                links: vec![],
                saved_text: None,
                saved_screenshot: None,
                duration_ms: 0,
            });
            return Ok(serde_json::to_string_pretty(&json!({
                "installed": true,
                "engine": "chromium-headless",
                "output": version
            }))?);
        }

        let target_url: String = match action {
            "open" => args
                .get("url")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("missing required string parameter `url`"))?
                .to_string(),
            "click" => {
                let idx = args
                    .get("link_index")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as usize)
                    .ok_or_else(|| {
                        anyhow::anyhow!("missing required integer `link_index` for action `click`")
                    })?;
                self.last_browser_links
                    .iter()
                    .find(|l| l.index == idx)
                    .map(|l| l.url.clone())
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "link_index {} not found (open a page first; {} links available)",
                            idx,
                            self.last_browser_links.len()
                        )
                    })?
            }
            other => anyhow::bail!(
                "unsupported sandbox_browse action '{}' (use 'open', 'click', or 'install_browser')",
                other
            ),
        };

        let session = self.ensure_vm().await?;
        let mut client = session.connect().await?;
        let result = browse_open(
            &mut client,
            action,
            &target_url,
            save_text_to,
            save_screenshot_to,
            timeout_secs,
        )
        .await?;

        self.last_browser_links = result.links.clone();

        self.audit.emit(AuditEventKind::BrowserAction {
            action: result.action.clone(),
            url: result.final_url.clone(),
            engine: result.engine.clone(),
            status_code: result.status_code,
            title: result.title.clone(),
            text_preview: result.text.clone(),
            links: result.links.clone(),
            saved_text: result.saved_text.clone(),
            saved_screenshot: result.saved_screenshot.clone(),
            duration_ms: result.duration_ms,
        });

        Ok(serde_json::to_string_pretty(&result)?)
    }

    async fn tool_snapshot_save(&mut self, args: &Value) -> Result<String> {
        let name = args
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("missing required string parameter `name`"))?;
        let description = args
            .get("description")
            .and_then(|v| v.as_str())
            .unwrap_or("");

        let session = self.ensure_vm().await?;
        let live_rootfs = session.rootfs_dir.clone();
        let sess_id = session.session_id.clone();

        // Flush guest filesystem buffers before cloning the rootfs snapshot.
        let mut client = session.connect().await?;
        let _ = client.exec("sync", 10).await;

        let meta = save_snapshot(&self.paths, &live_rootfs, name, description, &sess_id)?;

        self.audit.emit(AuditEventKind::SnapshotSaved {
            name: meta.name.clone(),
            description: meta.description.clone(),
        });

        Ok(serde_json::to_string_pretty(&meta)?)
    }

    async fn tool_snapshot_restore(&mut self, args: &Value) -> Result<String> {
        let name = args
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("missing required string parameter `name`"))?;

        self.reset_vm(Some(name)).await?;

        Ok(serde_json::to_string_pretty(&json!({
            "restored": true,
            "snapshot": name
        }))?)
    }

    async fn tool_snapshot_list(&self) -> Result<String> {
        let snaps = list_snapshots(&self.paths)?;
        Ok(serde_json::to_string_pretty(&json!({
            "snapshots": snaps
        }))?)
    }

    async fn tool_diff(&mut self) -> Result<String> {
        let session = self.ensure_vm().await?;
        let mut client = session.connect().await?;
        let (diff, changed_files) = client.diff().await?;

        self.paths.ensure_base_dirs()?;
        let patch_path = self.paths.latest_patch_path();
        fs::write(&patch_path, &diff)?;
        self.log(&format!(
            "saved patch ({} bytes, {} changed file(s)) to {}",
            diff.len(),
            changed_files,
            patch_path.display()
        ));

        self.audit.emit(AuditEventKind::DiffGenerated {
            changed_files,
            patch_file: patch_path.display().to_string(),
            diff: diff.clone(),
        });

        Ok(serde_json::to_string_pretty(&json!({
            "changed_files": changed_files,
            "patch_file": patch_path.display().to_string(),
            "diff": diff
        }))?)
    }

    async fn tool_reset(&mut self) -> Result<String> {
        self.reset_vm(None).await?;
        Ok(serde_json::to_string_pretty(&json!({
            "reset": true,
            "message": "Previous microVM terminated, ephemeral rootfs destroyed, and fresh microVM booted."
        }))?)
    }
}

impl Drop for McpServer {
    fn drop(&mut self) {
        if let Some(mut session) = self.session.take() {
            session.shutdown();
        }
    }
}

/// Run the MCP JSON-RPC 2.0 server over `stdio`.
pub async fn run(paths: &KrunboxPaths, args: &McpArgs, verbose: bool) -> Result<()> {
    let host_root = std::env::current_dir()?;
    let mut server = McpServer::new(paths.clone(), host_root, args, verbose);

    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();

    server.log("MCP stdio server ready (waiting for JSON-RPC 2.0 messages)");

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let response = match serde_json::from_str::<JsonRpcRequest>(trimmed) {
            Ok(req) => server.handle_request(req).await,
            Err(e) => Some(JsonRpcResponse::err(
                Value::Null,
                -32700,
                format!("Parse error: {}", e),
            )),
        };

        if let Some(resp) = response {
            let encoded = serde_json::to_string(&resp)?;
            stdout.write_all(encoded.as_bytes()).await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await?;
        }
    }

    server.shutdown();
    Ok(())
}

/// MCP `tools/list` schema definitions for the complete LLM OS sandbox.
pub fn tool_definitions() -> Value {
    json!([
        {
            "name": "sandbox_sync_in",
            "description": "Package specified host paths into a tar.gz stream (automatically excluding .env, .env.*, .git/hooks/*, *.pem, *.key, id_rsa*, and node_modules/) and sync them into /workspace inside the hardware-isolated microVM with a clean baseline git commit.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "paths": {
                        "type": "array",
                        "items": { "type": "string" },
                        "default": ["."],
                        "description": "Relative host paths to sync into /workspace."
                    },
                    "exclude": {
                        "type": "array",
                        "items": { "type": "string" },
                        "default": [],
                        "description": "Additional glob patterns to exclude (mandatory secret/hook exclusions always apply)."
                    }
                }
            }
        },
        {
            "name": "sandbox_exec",
            "description": "Execute any shell command inside /workspace in the hardware-isolated Alpine Linux microVM (including `apk add`, `pip`, `npm`, builds, tests) with strict wall-clock timeout enforcement.",
            "inputSchema": {
                "type": "object",
                "required": ["command"],
                "properties": {
                    "command": {
                        "type": "string",
                        "description": "Shell command to execute via `sh -c <command>` inside /workspace."
                    },
                    "timeout_secs": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 300,
                        "default": 60
                    }
                }
            }
        },
        {
            "name": "sandbox_read_file",
            "description": "Read a file from /workspace inside the microVM with strict path confinement and byte size limits.",
            "inputSchema": {
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": { "type": "string" },
                    "max_bytes": { "type": "integer", "minimum": 1, "maximum": 4194304, "default": 65536 }
                }
            }
        },
        {
            "name": "sandbox_write_file",
            "description": "Create or overwrite a UTF-8 file inside /workspace inside the microVM (automatically creates parent directories; blocks protected secret/hook paths).",
            "inputSchema": {
                "type": "object",
                "required": ["path", "content"],
                "properties": {
                    "path": { "type": "string", "description": "Relative path inside /workspace." },
                    "content": { "type": "string", "description": "UTF-8 file content to write." },
                    "create_dirs": { "type": "boolean", "default": true }
                }
            }
        },
        {
            "name": "sandbox_list_dir",
            "description": "List files and directories inside /workspace in the microVM.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "default": "." },
                    "max_depth": { "type": "integer", "minimum": 1, "maximum": 6, "default": 2 }
                }
            }
        },
        {
            "name": "sandbox_search",
            "description": "Recursively search for a text substring across files in /workspace inside the microVM.",
            "inputSchema": {
                "type": "object",
                "required": ["query"],
                "properties": {
                    "query": { "type": "string" },
                    "path": { "type": "string", "default": "." },
                    "max_results": { "type": "integer", "minimum": 1, "maximum": 200, "default": 50 }
                }
            }
        },
        {
            "name": "sandbox_bg_start",
            "description": "Start a long-running background process (e.g., web server, API, database, file watcher) inside /workspace in the microVM.",
            "inputSchema": {
                "type": "object",
                "required": ["command"],
                "properties": {
                    "command": { "type": "string" }
                }
            }
        },
        {
            "name": "sandbox_bg_logs",
            "description": "Check whether a background process is running and read its recent combined stdout/stderr logs.",
            "inputSchema": {
                "type": "object",
                "required": ["process_id"],
                "properties": {
                    "process_id": { "type": "string" },
                    "tail_lines": { "type": "integer", "minimum": 1, "maximum": 500, "default": 80 }
                }
            }
        },
        {
            "name": "sandbox_bg_stop",
            "description": "Terminate a background process and its entire process group inside the microVM.",
            "inputSchema": {
                "type": "object",
                "required": ["process_id"],
                "properties": {
                    "process_id": { "type": "string" }
                }
            }
        },
        {
            "name": "sandbox_browse",
            "description": "Operate a headless browser inside the isolated microVM (renders live in the `krunbox watch` Browser Box). Supports opening URLs, clicking numbered links, saving page text/screenshots into /workspace, and installing full Headless Chromium (`action: 'install_browser'`).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["open", "click", "install_browser"],
                        "default": "open"
                    },
                    "url": {
                        "type": "string",
                        "description": "HTTP/HTTPS URL to open (for action='open')."
                    },
                    "link_index": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "1-based link number from the previous page (for action='click')."
                    },
                    "save_text_to": {
                        "type": "string",
                        "description": "Optional relative path in /workspace to save extracted page text."
                    },
                    "save_screenshot_to": {
                        "type": "string",
                        "description": "Optional relative path in /workspace to save PNG screenshot (when Chromium is installed)."
                    },
                    "timeout_secs": {
                        "type": "integer",
                        "minimum": 5,
                        "maximum": 120,
                        "default": 30
                    }
                }
            }
        },
        {
            "name": "sandbox_snapshot_save",
            "description": "Save a persistent named OS snapshot of the current microVM rootfs (including all installed apk/pip/npm/Chromium packages and /workspace).",
            "inputSchema": {
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string", "description": "Alphanumeric snapshot name (e.g. 'py-browser-ready')." },
                    "description": { "type": "string", "default": "" }
                }
            }
        },
        {
            "name": "sandbox_snapshot_restore",
            "description": "Shut down the current microVM and boot cleanly from a previously saved persistent OS snapshot.",
            "inputSchema": {
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string" }
                }
            }
        },
        {
            "name": "sandbox_snapshot_list",
            "description": "List all saved persistent microVM OS snapshots.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        },
        {
            "name": "sandbox_diff",
            "description": "Return the unified git diff of all changes made inside /workspace since the last sandbox_sync_in, and save the patch on the host so the user can review and apply it with `krunbox apply`.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        },
        {
            "name": "sandbox_reset",
            "description": "Terminate the current microVM worker, destroy the ephemeral rootfs, and boot a fresh hardware-isolated microVM.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_definitions_expose_all_agent_os_tools() {
        let defs = tool_definitions();
        let arr = defs.as_array().unwrap();
        let names: Vec<&str> = arr.iter().map(|t| t["name"].as_str().unwrap()).collect();
        for required in [
            "sandbox_sync_in",
            "sandbox_exec",
            "sandbox_read_file",
            "sandbox_write_file",
            "sandbox_list_dir",
            "sandbox_search",
            "sandbox_bg_start",
            "sandbox_bg_logs",
            "sandbox_bg_stop",
            "sandbox_browse",
            "sandbox_snapshot_save",
            "sandbox_snapshot_restore",
            "sandbox_snapshot_list",
            "sandbox_diff",
            "sandbox_reset",
        ] {
            assert!(names.contains(&required), "missing tool {}", required);
        }
    }

    #[tokio::test]
    async fn initialize_and_tools_list_return_valid_jsonrpc() {
        let tmp = std::env::temp_dir().join(format!("krunbox-mcp-unit-{}", std::process::id()));
        let paths = KrunboxPaths::resolve(Some(tmp.clone()));
        let spec = McpArgs {
            vcpus: 2,
            ram_mib: 1024,
            open_terminal: false,
            snapshot: None,
        };
        let mut server = McpServer::new(paths, std::env::temp_dir(), &spec, false);

        let init_req: JsonRpcRequest = serde_json::from_value(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2024-11-05" }
        }))
        .unwrap();
        let init_resp = server.handle_request(init_req).await.unwrap();
        assert!(init_resp.error.is_none());
        assert_eq!(init_resp.result.unwrap()["serverInfo"]["name"], "krunbox");

        let notif: JsonRpcRequest = serde_json::from_value(json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }))
        .unwrap();
        assert!(server.handle_request(notif).await.is_none());

        let list_req: JsonRpcRequest = serde_json::from_value(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list"
        }))
        .unwrap();
        let list_resp = server.handle_request(list_req).await.unwrap();
        assert_eq!(
            list_resp.result.unwrap()["tools"].as_array().unwrap().len(),
            15
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
