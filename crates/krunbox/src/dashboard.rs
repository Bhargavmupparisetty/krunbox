//! Persistent JSON state & singleton sub-terminal launcher for the read-only
//! `krunbox dashboard` live AppSec dashboard.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub const DASHBOARD_MARKER: &str = "__STRAWBERRY_DASHBOARD__:";

/// Canonical ordered list of the 28 `strawberry` AppSec, Perf & DevSecOps modules.
pub const STRAWBERRY_TOOLS: &[&str] = &[
    "crawl",
    "cdp",
    "perf",
    "nslookup",
    "tls-audit",
    "headers-cors",
    "auth-session",
    "input-audit",
    "secrets-scan",
    "dir-probe",
    "dep-audit",
    "osv-scan",
    "sast",
    "rate-limit",
    "graphql-openapi",
    "tech-fingerprint",
    "port-audit",
    "trivy",
    "gitleaks",
    "semgrep",
    "checkov",
    "sbom",
    "hadolint",
    "eco-audit",
    "testssl",
    "schemathesis",
    "zap-baseline",
    "report",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolRunStatus {
    pub done: bool,
    pub summary: String,
    pub findings_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DashboardFinding {
    pub severity: String,
    pub tool: String,
    pub title: String,
    pub detail: String,
    pub patch: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DashboardState {
    pub session_active: bool,
    pub target: String,
    pub vcpus: u8,
    pub ram_mib: u32,
    pub vm_session_id: String,
    pub total_commands: usize,
    pub last_action: String,
    pub updated_epoch_ms: u64,
    pub tools: BTreeMap<String, ToolRunStatus>,
    pub findings: Vec<DashboardFinding>,
}

impl DashboardState {
    pub fn new_session(vcpus: u8, ram_mib: u32) -> Self {
        let mut tools = BTreeMap::new();
        for &name in STRAWBERRY_TOOLS {
            tools.insert(
                name.to_string(),
                ToolRunStatus {
                    done: false,
                    summary: "ready".to_string(),
                    findings_count: 0,
                },
            );
        }
        Self {
            session_active: true,
            target: "(awaiting target)".to_string(),
            vcpus,
            ram_mib,
            vm_session_id: String::new(),
            total_commands: 0,
            last_action: "Session started".to_string(),
            updated_epoch_ms: now_ms(),
            tools,
            findings: Vec::new(),
        }
    }

    pub fn resume_or_new(path: &Path, vcpus: u8, ram_mib: u32) -> Self {
        if let Some(mut existing) = Self::load(path) {
            existing.session_active = true;
            existing.vcpus = vcpus;
            existing.ram_mib = ram_mib;
            existing.last_action = "Session connected".to_string();
            return existing;
        }
        Self::new_session(vcpus, ram_mib)
    }

    pub fn load(path: &Path) -> Option<Self> {
        let raw = fs::read_to_string(path).ok()?;
        serde_json::from_str(&raw).ok()
    }

    pub fn save(&mut self, path: &Path) {
        self.updated_epoch_ms = now_ms();
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let tmp = path.with_extension("json.tmp");
            if fs::write(&tmp, json).is_ok() {
                let _ = fs::rename(&tmp, path);
            }
        }
    }

    pub fn apply_strawberry_event(&mut self, ev: StrawberryDashboardEvent) {
        if !ev.target.is_empty() && ev.target != "." {
            let new_host = extract_host(&ev.target);
            let prev_host = extract_host(&self.target);
            if let (Some(ph), Some(nh)) = (&prev_host, &new_host) {
                if ph != nh {
                    // Switching to a new target application — start a clean audit scoreboard.
                    for &name in STRAWBERRY_TOOLS {
                        self.tools.insert(
                            name.to_string(),
                            ToolRunStatus {
                                done: false,
                                summary: "ready".to_string(),
                                findings_count: 0,
                            },
                        );
                    }
                    self.findings.clear();
                }
            }
            // Keep web target URL displayed when local workspace scanners (osv-scan/sast) run alongside it.
            if new_host.is_some() || self.target == "(awaiting target)" {
                self.target = ev.target;
            }
        }
        self.last_action = format!("strawberry {} → {}", ev.tool, ev.summary);
        self.tools.insert(
            ev.tool.clone(),
            ToolRunStatus {
                done: true,
                summary: ev.summary,
                findings_count: ev.findings.len(),
            },
        );
        if ev.tool != "report" {
            self.findings.retain(|f| f.tool != ev.tool);
        }
        for f in ev.findings {
            let exists = self
                .findings
                .iter()
                .any(|e| e.tool == f.tool && e.title == f.title);
            if !exists {
                self.findings.push(f);
            }
        }
        self.findings
            .sort_by_key(|f| (severity_rank(&f.severity), f.tool.clone(), f.title.clone()));
    }

    pub fn severity_counts(&self) -> (usize, usize, usize, usize, usize) {
        let (mut c, mut h, mut m, mut l, mut i) = (0, 0, 0, 0, 0);
        for f in &self.findings {
            match f.severity.to_ascii_lowercase().as_str() {
                "critical" => c += 1,
                "high" => h += 1,
                "medium" => m += 1,
                "low" => l += 1,
                _ => i += 1,
            }
        }
        (c, h, m, l, i)
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct StrawberryDashboardEvent {
    pub tool: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub findings: Vec<DashboardFinding>,
}

/// Extract any `__STRAWBERRY_DASHBOARD__:{...}` marker lines from command `stdout`,
/// returning `(cleaned_stdout, parsed_events)` so the main terminal stays clutter-free
/// while the dedicated dashboard sub-terminal updates live.
pub fn extract_strawberry_markers(stdout: &str) -> (String, Vec<StrawberryDashboardEvent>) {
    let mut clean_lines = Vec::new();
    let mut events = Vec::new();
    let mut saw_marker = false;

    for line in stdout.lines() {
        if let Some(json_part) = line.strip_prefix(DASHBOARD_MARKER) {
            saw_marker = true;
            if let Ok(ev) = serde_json::from_str::<StrawberryDashboardEvent>(json_part.trim()) {
                events.push(ev);
            }
        } else {
            clean_lines.push(line);
        }
    }

    if !saw_marker {
        return (stdout.to_string(), events);
    }

    let mut cleaned = clean_lines.join("\n");
    if stdout.ends_with('\n') && !cleaned.is_empty() {
        cleaned.push('\n');
    }
    (cleaned, events)
}

fn extract_host(target: &str) -> Option<String> {
    let trimmed = target.trim();
    if trimmed.is_empty() || trimmed.starts_with('(') {
        return None;
    }
    let after_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))?;
    let host = after_scheme.split('/').next()?.split(':').next()?.trim();
    if host.is_empty() {
        None
    } else {
        Some(host.to_ascii_lowercase())
    }
}

fn severity_rank(sev: &str) -> u8 {
    match sev.to_ascii_lowercase().as_str() {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Check whether a `krunbox dashboard` sub-terminal is already alive for `data_dir`.
pub fn active_dashboard_pid(data_dir: &Path) -> Option<u32> {
    let pid_path = data_dir.join("state").join("dashboard.pid");
    let raw = fs::read_to_string(&pid_path).ok()?;
    let pid: u32 = raw.trim().parse().ok()?;
    if is_live_krunbox_pid(pid) {
        Some(pid)
    } else {
        let _ = fs::remove_file(&pid_path);
        None
    }
}

fn is_dashboard_launch_in_progress(data_dir: &Path) -> bool {
    let stamp = data_dir.join("state").join("dashboard.launching");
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

fn mark_dashboard_launching(data_dir: &Path) {
    let state_dir = data_dir.join("state");
    let _ = fs::create_dir_all(&state_dir);
    let _ = fs::write(state_dir.join("dashboard.launching"), b"1");
}

fn is_live_krunbox_pid(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        let proc_dir = PathBuf::from(format!("/proc/{}", pid));
        if !proc_dir.is_dir() {
            return false;
        }
        fs::read(proc_dir.join("cmdline"))
            .map(|b| String::from_utf8_lossy(&b).contains("krunbox"))
            .unwrap_or(false)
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

/// Spawn a separate, read-only `krunbox dashboard` sub-terminal (singleton: never duplicates!).
pub fn launch_dashboard_terminal(data_dir: &Path) -> bool {
    if active_dashboard_pid(data_dir).is_some() || is_dashboard_launch_in_progress(data_dir) {
        return false;
    }

    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let dash_args = vec![
        "--data-dir".to_string(),
        data_dir.display().to_string(),
        "dashboard".to_string(),
    ];

    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none() {
            return false;
        }
        let title = "krunbox — Live Security Dashboard (Read-Only)";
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
            let exists = std::env::var_os("PATH")
                .map(|p| std::env::split_paths(&p).any(|d| d.join(bin).is_file()))
                .unwrap_or(false);
            if !exists {
                continue;
            }
            if Command::new(bin)
                .args(*prefix)
                .arg(&exe)
                .args(&dash_args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .is_ok()
            {
                mark_dashboard_launching(data_dir);
                return true;
            }
        }
        false
    }

    #[cfg(target_os = "macos")]
    {
        let script = format!(
            "tell application \"Terminal\" to do script \"'{}' --data-dir '{}' dashboard\"",
            exe.display(),
            data_dir.display()
        );
        let ok = Command::new("osascript")
            .args(["-e", &script])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok();
        if ok {
            mark_dashboard_launching(data_dir);
        }
        ok
    }

    #[cfg(target_os = "windows")]
    {
        let ok = Command::new("wt.exe")
            .args(["new-tab", "--title", "krunbox — Live Security Dashboard"])
            .arg(&exe)
            .args(&dash_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok();
        if ok {
            mark_dashboard_launching(data_dir);
        }
        ok
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (exe, dash_args);
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_and_strips_strawberry_dashboard_markers() {
        let raw = "STRAWBERRY NSLOOKUP — example.com\n\
                   __STRAWBERRY_DASHBOARD__:{\"tool\":\"nslookup\",\"target\":\"https://example.com\",\"summary\":\"A=1 CAA=0\",\"findings\":[{\"severity\":\"low\",\"tool\":\"nslookup\",\"title\":\"Missing CAA\",\"detail\":\"No CAA\",\"patch\":\"Add CAA\"}]}\n";
        let (clean, events) = extract_strawberry_markers(raw);
        assert_eq!(clean, "STRAWBERRY NSLOOKUP — example.com\n");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].tool, "nslookup");

        let mut state = DashboardState::new_session(2, 1024);
        state.apply_strawberry_event(events[0].clone());
        assert!(state.tools["nslookup"].done);
        assert_eq!(state.severity_counts(), (0, 0, 0, 1, 0));
    }

    #[test]
    fn singleton_dashboard_pid_guard_blocks_duplicate_spawn() {
        let dir = std::env::temp_dir().join(format!("krunbox-dash-pid-{}", std::process::id()));
        let state = dir.join("state");
        fs::create_dir_all(&state).unwrap();
        let pid_file = state.join("dashboard.pid");

        fs::write(&pid_file, "999999\n").unwrap();
        assert_eq!(active_dashboard_pid(&dir), None);

        let me = std::process::id();
        fs::write(&pid_file, format!("{}\n", me)).unwrap();
        assert_eq!(active_dashboard_pid(&dir), Some(me));
        assert!(!launch_dashboard_terminal(&dir));

        let _ = fs::remove_dir_all(&dir);
    }
}
