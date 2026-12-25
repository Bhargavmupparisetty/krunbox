//! Structured JSONL audit stream for live observability (`krunbox watch`) and
//! cross-platform detached terminal launching (`krunbox mcp --open-terminal`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// A single timestamped observability event emitted by `krunbox mcp`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEvent {
    pub ts_epoch_ms: u64,
    pub session_id: String,
    #[serde(flatten)]
    pub kind: AuditEventKind,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum AuditEventKind {
    SessionStarted {
        vcpus: u8,
        ram_mib: u32,
        host_root: String,
    },
    VmBooting {
        vcpus: u8,
        ram_mib: u32,
    },
    VmReady {
        vm_session_id: String,
    },
    SyncInStart {
        paths: Vec<String>,
        exclude: Vec<String>,
    },
    SyncInDone {
        files_synced: usize,
        host_excluded: usize,
        guest_excluded: usize,
        archive_bytes: usize,
        baseline_commit: String,
    },
    ExecStart {
        command: String,
        timeout_secs: u64,
    },
    ExecDone {
        command: String,
        exit_code: i32,
        stdout: String,
        stderr: String,
        duration_ms: u64,
        timed_out: bool,
    },
    ReadFile {
        path: String,
        bytes_read: usize,
        total_bytes: u64,
        truncated: bool,
        is_binary: bool,
    },
    WriteFile {
        path: String,
        bytes_written: usize,
    },
    ListDir {
        path: String,
        entry_count: usize,
    },
    Search {
        query: String,
        match_count: usize,
    },
    BgStart {
        process_id: String,
        pid: u32,
        command: String,
    },
    BgLogs {
        process_id: String,
        running: bool,
        exit_code: Option<i32>,
        logs: String,
    },
    BgStop {
        process_id: String,
    },
    BrowserAction {
        action: String,
        url: String,
        engine: String,
        status_code: u16,
        title: String,
        text_preview: String,
        links: Vec<crate::vm::browser::BrowserLink>,
        saved_text: Option<String>,
        saved_screenshot: Option<String>,
        duration_ms: u64,
    },
    SnapshotSaved {
        name: String,
        description: String,
    },
    SnapshotRestored {
        name: String,
    },
    DiffGenerated {
        changed_files: usize,
        patch_file: String,
        diff: String,
    },
    VmResetStart,
    VmResetDone,
    ToolError {
        tool: String,
        message: String,
    },
    SessionEnded,
}

/// Append-only JSONL event writer used by `krunbox mcp` (never touches `stdout`).
pub struct AuditWriter {
    path: PathBuf,
    session_id: String,
    verbose: bool,
}

impl AuditWriter {
    /// Initialize a fresh session event log at `path` (truncating previous session history
    /// so `krunbox watch` always opens cleanly on the active session).
    pub fn new(path: PathBuf, session_id: String, verbose: bool) -> Self {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        // Truncate for the new session so a newly spawned watch window replays just this session.
        let _ = fs::write(&path, b"");
        Self {
            path,
            session_id,
            verbose,
        }
    }

    pub fn emit(&self, kind: AuditEventKind) {
        let ev = AuditEvent {
            ts_epoch_ms: now_epoch_ms(),
            session_id: self.session_id.clone(),
            kind,
        };
        let Ok(mut line) = serde_json::to_string(&ev) else {
            return;
        };
        line.push('\n');

        let res = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .and_then(|mut f| {
                f.write_all(line.as_bytes())?;
                f.flush()
            });

        if let Err(e) = res {
            if self.verbose {
                eprintln!("[krunbox mcp] audit write warning: {}", e);
            }
        }
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Format an epoch millisecond timestamp as `HH:MM:SS` (UTC) for compact terminal logs.
pub fn format_hms(ts_epoch_ms: u64) -> String {
    let total_secs = ts_epoch_ms / 1000;
    let secs_of_day = total_secs % 86_400;
    let h = secs_of_day / 3600;
    let m = (secs_of_day % 3600) / 60;
    let s = secs_of_day % 60;
    format!("{:02}:{:02}:{:02}", h, m, s)
}

/// Check whether a `krunbox watch` instance is already alive for `data_dir`.
pub fn active_watch_pid(data_dir: &Path) -> Option<u32> {
    let pid_path = data_dir.join("state").join("watch.pid");
    let raw = fs::read_to_string(&pid_path).ok()?;
    let pid: u32 = raw.trim().parse().ok()?;
    if is_live_krunbox_process(pid) {
        Some(pid)
    } else {
        // Stale PID file from a previously closed/killed terminal — clean up.
        let _ = fs::remove_file(&pid_path);
        None
    }
}

/// Check if a watch terminal was just launched in the last 3 seconds (prevents race conditions
/// when multiple tool calls arrive back-to-back before the terminal window boots `krunbox watch`).
fn is_watch_launch_in_progress(data_dir: &Path) -> bool {
    let stamp = data_dir.join("state").join("watch.launching");
    let Ok(meta) = fs::metadata(&stamp) else {
        return false;
    };
    let Ok(modified) = meta.modified() else {
        return false;
    };
    let Ok(age) = SystemTime::now().duration_since(modified) else {
        return false;
    };
    age.as_secs() < 3
}

fn mark_watch_launching(data_dir: &Path) {
    let state_dir = data_dir.join("state");
    let _ = fs::create_dir_all(&state_dir);
    let _ = fs::write(state_dir.join("watch.launching"), b"1");
}

fn is_live_krunbox_process(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }

    #[cfg(target_os = "linux")]
    {
        // Verify process exists AND is actually a krunbox process (guards against PID reuse).
        let proc_dir = PathBuf::from(format!("/proc/{}", pid));
        if !proc_dir.is_dir() {
            return false;
        }
        if let Ok(cmdline) = fs::read(proc_dir.join("cmdline")) {
            let text = String::from_utf8_lossy(&cmdline);
            return text.contains("krunbox");
        }
        false
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    {
        unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
    }

    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

/// Best-effort detached launch of a host terminal emulator window running `krunbox watch`.
///
/// Singleton behavior: if a `krunbox watch` terminal is already running (or launching) for
/// `data_dir`, reuses that existing window instead of spawning duplicate terminals.
/// Always redirects the launched terminal's stdio to null so it NEVER pollutes MCP `stdout`.
pub fn launch_watch_terminal(data_dir: &Path, verbose: bool) -> bool {
    if let Some(pid) = active_watch_pid(data_dir) {
        if verbose {
            eprintln!(
                "[krunbox mcp] reusing already-open live watch terminal (pid={})",
                pid
            );
        }
        return false;
    }
    if is_watch_launch_in_progress(data_dir) {
        if verbose {
            eprintln!("[krunbox mcp] live watch terminal launch already in progress; skipping duplicate");
        }
        return false;
    }

    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let watch_args = vec![
        "--data-dir".to_string(),
        data_dir.display().to_string(),
        "watch".to_string(),
    ];

    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none() {
            if verbose {
                eprintln!(
                    "[krunbox mcp] --open-terminal skipped: no DISPLAY or WAYLAND_DISPLAY found"
                );
            }
            return false;
        }

        let title = "krunbox — Live Sandbox Observer";
        let candidates: &[(&str, &[&str])] = &[
            ("kitty", &["--title", title, "--"]),
            ("alacritty", &["--title", title, "-e"]),
            ("wezterm", &["start", "--"]),
            ("gnome-terminal", &["--title", title, "--"]),
            ("kgx", &["--"]),
            ("ptyxis", &["--"]),
            ("konsole", &["--title", title, "-e"]),
            ("xfce4-terminal", &["--title", title, "-x"]),
            ("tilix", &["-e"]),
            ("foot", &["-T", title]),
            ("x-terminal-emulator", &["-e"]),
            ("xterm", &["-T", title, "-e"]),
        ];

        for (bin, prefix) in candidates {
            if !command_exists(bin) {
                continue;
            }
            let mut cmd = Command::new(bin);
            cmd.args(*prefix)
                .arg(&exe)
                .args(&watch_args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if cmd.spawn().is_ok() {
                mark_watch_launching(data_dir);
                if verbose {
                    eprintln!("[krunbox mcp] opened live watch terminal via `{}`", bin);
                }
                return true;
            }
        }
        false
    }

    #[cfg(target_os = "macos")]
    {
        let script = format!(
            "tell application \"Terminal\" to do script \"{} --data-dir {} watch\" \n tell application \"Terminal\" to activate",
            shell_quote(&exe.display().to_string()),
            shell_quote(&data_dir.display().to_string())
        );
        let ok = Command::new("osascript")
            .args(["-e", &script])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok();
        if ok {
            mark_watch_launching(data_dir);
            if verbose {
                eprintln!("[krunbox mcp] opened live watch terminal via Terminal.app");
            }
        }
        ok
    }

    #[cfg(target_os = "windows")]
    {
        let wt_ok = Command::new("wt.exe")
            .args(["new-tab", "--title", "krunbox — Live Sandbox Observer"])
            .arg(&exe)
            .args(&watch_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok();
        if wt_ok {
            mark_watch_launching(data_dir);
            return true;
        }
        let cmd_ok = Command::new("cmd")
            .args(["/C", "start", "krunbox — Live Sandbox Observer"])
            .arg(&exe)
            .args(&watch_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok();
        if cmd_ok {
            mark_watch_launching(data_dir);
        }
        cmd_ok
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (exe, watch_args, verbose);
        false
    }
}

#[cfg(target_os = "linux")]
fn command_exists(bin: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| dir.join(bin).is_file())
}

#[cfg(target_os = "macos")]
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_writer_roundtrips_jsonl_events() {
        let path = std::env::temp_dir().join(format!(
            "krunbox-audit-test-{}.jsonl",
            std::process::id()
        ));
        let writer = AuditWriter::new(path.clone(), "sess-1".to_string(), false);
        writer.emit(AuditEventKind::SessionStarted {
            vcpus: 2,
            ram_mib: 1024,
            host_root: "/tmp/demo".to_string(),
        });
        writer.emit(AuditEventKind::ExecStart {
            command: "uname -a".to_string(),
            timeout_secs: 60,
        });
        writer.emit(AuditEventKind::ExecDone {
            command: "uname -a".to_string(),
            exit_code: 0,
            stdout: "Linux\n".to_string(),
            stderr: String::new(),
            duration_ms: 12,
            timed_out: false,
        });

        let content = fs::read_to_string(&path).unwrap();
        let events: Vec<AuditEvent> = content
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(events.len(), 3);
        assert!(matches!(events[0].kind, AuditEventKind::SessionStarted { .. }));
        assert!(matches!(events[1].kind, AuditEventKind::ExecStart { .. }));
        assert!(matches!(events[2].kind, AuditEventKind::ExecDone { exit_code: 0, .. }));

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn format_hms_produces_expected_clock() {
        // 01:02:03 UTC
        let ms = ((3600 + 120 + 3) * 1000) as u64;
        assert_eq!(format_hms(ms), "01:02:03");
    }

    #[test]
    fn active_watch_pid_detects_live_process_and_cleans_stale_pid() {
        let dir = std::env::temp_dir().join(format!("krunbox-watch-pid-test-{}", std::process::id()));
        let state = dir.join("state");
        fs::create_dir_all(&state).unwrap();

        // Dead PID should return None and delete stale file
        let pid_file = state.join("watch.pid");
        fs::write(&pid_file, "999999\n").unwrap();
        assert_eq!(active_watch_pid(&dir), None);
        assert!(!pid_file.exists());

        // Current test binary process contains "krunbox" in cmdline -> detected as live,
        // and launch_watch_terminal must NOT spawn a duplicate window.
        let me = std::process::id();
        fs::write(&pid_file, format!("{}\n", me)).unwrap();
        assert_eq!(active_watch_pid(&dir), Some(me));
        assert!(!launch_watch_terminal(&dir, false));

        let _ = fs::remove_dir_all(&dir);
    }
}
