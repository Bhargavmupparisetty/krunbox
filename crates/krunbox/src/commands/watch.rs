use std::fs::{self, File};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::time::Duration;

use anyhow::Result;
use owo_colors::OwoColorize;
use unicode_width::UnicodeWidthChar;

use crate::audit::{format_hms, AuditEvent, AuditEventKind};
use crate::cli::WatchArgs;
use crate::config::KrunboxPaths;
use crate::dashboard::launch_dashboard_terminal;
use crate::ui::{self, visible_width, StatusCard, Tone};

/// RAII guard that registers this `krunbox watch` process PID so `krunbox mcp --open-terminal`
/// reuses this open terminal window instead of spawning duplicate windows.
struct WatchPidGuard {
    pid_path: std::path::PathBuf,
    pid: u32,
}

impl WatchPidGuard {
    fn acquire(paths: &KrunboxPaths) -> Self {
        let pid_path = paths.watch_pid_path();
        let pid = std::process::id();
        let _ = fs::write(&pid_path, format!("{}\n", pid));
        // Clear any pending launch debounce marker now that we're live.
        let _ = fs::remove_file(paths.state_dir().join("watch.launching"));
        Self { pid_path, pid }
    }
}

impl Drop for WatchPidGuard {
    fn drop(&mut self) {
        if let Ok(raw) = fs::read_to_string(&self.pid_path) {
            if raw.trim() == self.pid.to_string() {
                let _ = fs::remove_file(&self.pid_path);
            }
        }
    }
}

/// Live real-time terminal viewer for LLM actions happening inside `krunbox mcp`.
pub async fn run(paths: &KrunboxPaths, args: &WatchArgs, show_banner: bool) -> Result<()> {
    paths.ensure_base_dirs()?;
    let _pid_guard = if !args.exit_on_end {
        if !args.no_dashboard {
            // Spawn ONE read-only Live Security Dashboard sub-terminal (reuses existing if open).
            launch_dashboard_terminal(&paths.data_dir);
        }
        Some(WatchPidGuard::acquire(paths))
    } else {
        None
    };
    let events_path = paths.live_events_path();

    if show_banner {
        ui::print_banner();
    }

    StatusCard::new("Live Sandbox Observer")
        .row("Event Stream", events_path.display().to_string(), Tone::Muted)
        .row(
            "Mode",
            if args.tail_only {
                "Tail Only (new events)"
            } else {
                "Active Session Replay + Live Stream"
            },
            Tone::Accent,
        )
        .row("Controls", "Press Ctrl-C to stop watching", Tone::Good)
        .print();
    println!();

    ui::print_section("Live Activity Feed");
    println!();

    let mut offset: u64 = if args.tail_only {
        fs::metadata(&events_path).map(|m| m.len()).unwrap_or(0)
    } else {
        0
    };
    let mut waiting_notice_printed = false;

    loop {
        if let Ok(meta) = fs::metadata(&events_path) {
            let file_len = meta.len();
            // Detect truncation when a new MCP session starts and seamlessly stream it in this window.
            if file_len < offset {
                offset = 0;
                println!(
                    "  {}",
                    "────────────────────────── New Sandbox Session ──────────────────────────"
                        .bright_cyan()
                );
                println!();
            }

            if file_len > offset {
                if !args.no_dashboard && !args.exit_on_end {
                    // Auto-reopen the read-only dashboard sub-terminal if the user closed it by mistake.
                    // Singleton PID guard + 3s launch debounce ensures it never spawns duplicates.
                    launch_dashboard_terminal(&paths.data_dir);
                }
                if let Ok(mut file) = File::open(&events_path) {
                    if file.seek(SeekFrom::Start(offset)).is_ok() {
                        let mut reader = BufReader::new(file);
                        let mut line = String::new();
                        loop {
                            line.clear();
                            match reader.read_line(&mut line) {
                                Ok(0) => break,
                                Ok(n) => {
                                    // Wait for complete newline-terminated JSONL record.
                                    if !line.ends_with('\n') {
                                        break;
                                    }
                                    offset += n as u64;
                                    let trimmed = line.trim();
                                    if !trimmed.is_empty() {
                                        if let Ok(ev) = serde_json::from_str::<AuditEvent>(trimmed) {
                                            let is_end =
                                                matches!(ev.kind, AuditEventKind::SessionEnded);
                                            render_event(&ev);
                                            if is_end && args.exit_on_end {
                                                return Ok(());
                                            }
                                        }
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                    }
                }
                waiting_notice_printed = false;
            } else if !waiting_notice_printed && offset == 0 {
                println!(
                    "  {} {}",
                    "⋯".bright_black(),
                    "Waiting for an AI agent to connect to `krunbox mcp`...".bright_black()
                );
                waiting_notice_printed = true;
            }
        } else if !waiting_notice_printed {
            println!(
                "  {} {}",
                "⋯".bright_black(),
                "Waiting for an AI agent to connect to `krunbox mcp`...".bright_black()
            );
            waiting_notice_printed = true;
        }

        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(80)) => {}
            _ = tokio::signal::ctrl_c() => {
                println!();
                ui::print_check_warn("Stopped", "detached from live sandbox stream");
                println!();
                return Ok(());
            }
        }
    }
}

/// Detect the usable inner width of a rounded box based on the live terminal width.
fn detect_box_inner_width() -> usize {
    #[cfg(unix)]
    {
        let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) };
        if rc == 0 && ws.ws_col >= 40 {
            // Outer box overhead: 2 leading spaces + "│ " (2) + " │" (2) = 6 columns.
            return (ws.ws_col as usize).saturating_sub(6).clamp(48, 110);
        }
    }
    76
}

#[derive(Clone, Copy)]
enum BoxColor {
    /// Violet/purple box for commands/actions written by the AI agent.
    Agent,
    /// Emerald green box for successful microVM results.
    Success,
    /// Bright red box for failed commands, timeouts, or errors.
    Error,
    /// Amber/yellow box for diffs & resets.
    Diff,
    /// Sky cyan box for file reads & metadata.
    Info,
    /// Bright teal/aqua box for Headless Browser views.
    Browser,
    /// Indigo box for background OS services.
    Service,
}

impl BoxColor {
    fn border(self, s: &str) -> String {
        match self {
            BoxColor::Agent => format!("{}", s.truecolor(192, 132, 252)),
            BoxColor::Success => format!("{}", s.truecolor(74, 222, 128)),
            BoxColor::Error => format!("{}", s.truecolor(248, 113, 113)),
            BoxColor::Diff => format!("{}", s.truecolor(251, 191, 36)),
            BoxColor::Info => format!("{}", s.truecolor(56, 189, 248)),
            BoxColor::Browser => format!("{}", s.truecolor(45, 212, 191)),
            BoxColor::Service => format!("{}", s.truecolor(129, 140, 248)),
        }
    }
}

#[derive(Clone, Copy)]
enum LineStyle {
    Command,
    Stdout,
    Stderr,
    Muted,
    DiffHeader,
    DiffHunk,
    DiffAdd,
    DiffDel,
    ErrorText,
    InfoText,
}

impl LineStyle {
    fn apply(self, text: &str) -> String {
        match self {
            LineStyle::Command => format!("{}", text.truecolor(248, 250, 252).bold()),
            LineStyle::Stdout => format!("{}", text.truecolor(226, 232, 240)),
            LineStyle::Stderr => format!("{}", text.truecolor(252, 165, 165)),
            LineStyle::Muted => format!("{}", text.bright_black()),
            LineStyle::DiffHeader => format!("{}", text.truecolor(248, 250, 252).bold()),
            LineStyle::DiffHunk => format!("{}", text.bright_cyan().bold()),
            LineStyle::DiffAdd => format!("{}", text.truecolor(74, 222, 128)),
            LineStyle::DiffDel => format!("{}", text.truecolor(248, 113, 113)),
            LineStyle::ErrorText => format!("{}", text.truecolor(254, 202, 202)),
            LineStyle::InfoText => format!("{}", text.truecolor(248, 250, 252)),
        }
    }
}

/// A logical row inside a rounded box; wrapped BEFORE applying ANSI styles so text can
/// never overflow the right border.
struct BoxRow {
    first_prefix: String,
    cont_prefix: String,
    text: String,
    style: LineStyle,
}

impl BoxRow {
    fn plain(text: impl Into<String>, style: LineStyle) -> Self {
        Self {
            first_prefix: String::new(),
            cont_prefix: String::new(),
            text: text.into(),
            style,
        }
    }

    fn prefixed(
        first_prefix: impl Into<String>,
        cont_prefix: impl Into<String>,
        text: impl Into<String>,
        style: LineStyle,
    ) -> Self {
        Self {
            first_prefix: first_prefix.into(),
            cont_prefix: cont_prefix.into(),
            text: text.into(),
            style,
        }
    }
}

/// Uniform 10-character high-contrast pill badge (`white` or deep dark on vibrant truecolor bg).
fn pill(label: &str, r: u8, g: u8, b: u8, light_text: bool) -> String {
    let centered = center_pad(label, 10);
    if light_text {
        format!(
            "{}",
            centered.truecolor(255, 255, 255).on_truecolor(r, g, b).bold()
        )
    } else {
        format!(
            "{}",
            centered.truecolor(10, 15, 28).on_truecolor(r, g, b).bold()
        )
    }
}

fn center_pad(text: &str, width: usize) -> String {
    let len = text.chars().count();
    if len >= width {
        return text.to_string();
    }
    let total = width - len;
    let left = total / 2;
    let right = total - left;
    format!("{}{}{}", " ".repeat(left), text, " ".repeat(right))
}

/// Render a rounded box (`╭─ header ──╮`, wrapped & styled content rows, `╰───╯`)
/// strictly bounded to `inner` visible columns so borders always align pixel-perfectly.
fn format_color_box(color: BoxColor, header: &str, rows: &[BoxRow], inner: usize) -> String {
    let inner = inner.max(visible_width(header) + 4);
    let mut out = String::new();

    let header_vis = visible_width(header);
    let right_dashes = (inner + 2).saturating_sub(header_vis + 3);
    out.push_str(&format!(
        "  {} {} {}\n",
        color.border("╭─"),
        header,
        color.border(&format!("{}╮", "─".repeat(right_dashes)))
    ));

    if rows.is_empty() {
        out.push_str(&format!(
            "  {} {}{} {}\n",
            color.border("│"),
            "(no output)".bright_black(),
            " ".repeat(inner.saturating_sub(11)),
            color.border("│")
        ));
    } else {
        for row in rows {
            let expanded = expand_tabs(&row.text);
            let first_pref_w = visible_width(&row.first_prefix);
            let cont_pref_w = visible_width(&row.cont_prefix);
            let avail_first = inner.saturating_sub(first_pref_w).max(1);
            let avail_cont = inner.saturating_sub(cont_pref_w).max(1);

            let chunks = wrap_text_cells(&expanded, avail_first, avail_cont);
            for (idx, chunk) in chunks.into_iter().enumerate() {
                let (pref, pref_w) = if idx == 0 {
                    (&row.first_prefix, first_pref_w)
                } else {
                    (&row.cont_prefix, cont_pref_w)
                };
                let styled_chunk = row.style.apply(&chunk);
                let line_w = pref_w + visible_width(&chunk);
                let pad = inner.saturating_sub(line_w);
                out.push_str(&format!(
                    "  {} {}{}{} {}\n",
                    color.border("│"),
                    pref,
                    styled_chunk,
                    " ".repeat(pad),
                    color.border("│")
                ));
            }
        }
    }

    out.push_str(&format!(
        "  {}\n",
        color.border(&format!("╰{}╯", "─".repeat(inner + 2)))
    ));
    out
}

fn expand_tabs(s: &str) -> String {
    s.replace('\t', "    ").replace('\r', "")
}

/// Word-aware cell-width wrapper for plain UTF-8 text (never splits ANSI codes because
/// styling is applied AFTER wrapping).
fn wrap_text_cells(text: &str, first_max: usize, cont_max: usize) -> Vec<String> {
    if text.is_empty() {
        return vec![String::new()];
    }
    let mut lines = Vec::new();
    let mut current = String::new();
    let mut cur_w = 0usize;
    let mut limit = first_max.max(1);

    for ch in text.chars() {
        // Skip non-printable control characters so terminal cursor never jumps.
        if ch.is_control() {
            continue;
        }
        let ch_w = UnicodeWidthChar::width(ch).unwrap_or(0);
        if cur_w + ch_w > limit && !current.is_empty() {
            // Try breaking cleanly at the last space in the second half of the line.
            if let Some(split_idx) = current.rfind(' ') {
                if split_idx > current.len() / 2 {
                    let tail = current[split_idx + 1..].to_string();
                    current.truncate(split_idx);
                    lines.push(current);
                    current = tail;
                    cur_w = visible_width(&current);
                    limit = cont_max.max(1);
                    if cur_w + ch_w > limit && !current.is_empty() {
                        lines.push(std::mem::take(&mut current));
                        cur_w = 0;
                    }
                    current.push(ch);
                    cur_w += ch_w;
                    continue;
                }
            }
            lines.push(std::mem::take(&mut current));
            cur_w = 0;
            limit = cont_max.max(1);
        }
        current.push(ch);
        cur_w += ch_w;
    }

    if !current.is_empty() || lines.is_empty() {
        lines.push(current);
    }
    lines
}

pub fn render_event(ev: &AuditEvent) {
    print!("{}", format_event(ev, detect_box_inner_width()));
}

pub fn format_event(ev: &AuditEvent, inner: usize) -> String {
    let ts = format_hms(ev.ts_epoch_ms);
    let ts_styled = format!("[{}]", ts).bright_black().to_string();
    let mut out = String::new();

    match &ev.kind {
        AuditEventKind::SessionStarted {
            vcpus,
            ram_mib,
            host_root,
        } => {
            out.push_str(&format!(
                "  {} {}  {} vCPU • {} MiB  {}\n",
                ts_styled,
                pill("SESSION", 14, 116, 144, true),
                vcpus.to_string().bright_cyan().bold(),
                ram_mib.to_string().bright_cyan().bold(),
                host_root.bright_black()
            ));
        }
        AuditEventKind::VmBooting { vcpus, ram_mib } => {
            out.push_str(&format!(
                "  {} {}  booting hardware-isolated microVM ({} vCPU, {} MiB RAM)...\n",
                ts_styled,
                pill("VM BOOT", 79, 70, 229, true),
                vcpus,
                ram_mib
            ));
        }
        AuditEventKind::VmReady { vm_session_id } => {
            out.push_str(&format!(
                "  {} {}  guest agent online on AF_VSOCK:5000 {}\n",
                ts_styled,
                pill("VM READY", 34, 197, 94, false),
                format!("({})", vm_session_id).bright_black()
            ));
        }
        AuditEventKind::SyncInStart { paths, .. } => {
            out.push_str(&format!(
                "  {} {}  packaging airlock tar.gz for [{}]...\n",
                ts_styled,
                pill("SYNC IN", 2, 132, 199, true),
                paths.join(", ").bright_cyan()
            ));
        }
        AuditEventKind::SyncInDone {
            files_synced,
            host_excluded,
            guest_excluded,
            archive_bytes,
            baseline_commit,
        } => {
            let blocked = host_excluded + guest_excluded;
            out.push_str(&format!(
                "  {} {}  {} file(s) synced ({} B) • {} secrets/hooks blocked • base {}\n",
                ts_styled,
                pill("SYNCED", 34, 197, 94, false),
                files_synced.to_string().bright_green().bold(),
                archive_bytes,
                blocked.to_string().yellow().bold(),
                baseline_commit.bright_cyan()
            ));
        }
        AuditEventKind::ExecStart {
            command,
            timeout_secs,
        } => {
            out.push('\n');
            let header = format!(
                "{} {}  {}  {}",
                pill("EXEC", 124, 58, 237, true),
                "Agent Command".truecolor(216, 180, 254).bold(),
                ts_styled,
                format!("timeout {}s", timeout_secs).bright_black()
            );
            let rows: Vec<BoxRow> = command
                .lines()
                .enumerate()
                .map(|(idx, cmd_line)| {
                    let pref = if idx == 0 {
                        format!("{} ", "$".truecolor(192, 132, 252).bold())
                    } else {
                        format!("{} ", ">".bright_black())
                    };
                    BoxRow::prefixed(pref, "  ", cmd_line, LineStyle::Command)
                })
                .collect();
            out.push_str(&format_color_box(BoxColor::Agent, &header, &rows, inner));
        }
        AuditEventKind::ExecDone {
            exit_code,
            stdout,
            stderr,
            duration_ms,
            timed_out,
            ..
        } => {
            let (color, badge, status_text) = if *timed_out {
                (
                    BoxColor::Error,
                    pill("TIMEOUT", 239, 68, 68, true),
                    format!("⏱ exit {}  •  {}ms", exit_code, duration_ms)
                        .truecolor(252, 165, 165)
                        .bold()
                        .to_string(),
                )
            } else if *exit_code == 0 {
                (
                    BoxColor::Success,
                    pill("RESULT", 34, 197, 94, false),
                    format!("✓ exit 0  •  {}ms", duration_ms)
                        .truecolor(134, 239, 172)
                        .bold()
                        .to_string(),
                )
            } else {
                (
                    BoxColor::Error,
                    pill("RESULT", 239, 68, 68, true),
                    format!("✗ exit {}  •  {}ms", exit_code, duration_ms)
                        .truecolor(252, 165, 165)
                        .bold()
                        .to_string(),
                )
            };

            let header = format!("{} {}  {}", badge, status_text, ts_styled);
            let mut rows = Vec::new();
            for line in stdout.lines().take(50) {
                rows.push(BoxRow::plain(line, LineStyle::Stdout));
            }
            if stdout.lines().count() > 50 {
                rows.push(BoxRow::plain(
                    "... (stdout truncated in live viewer)",
                    LineStyle::Muted,
                ));
            }
            for line in stderr.lines().take(30) {
                rows.push(BoxRow::prefixed(
                    format!("{} ", "!".truecolor(248, 113, 113).bold()),
                    "  ",
                    line,
                    LineStyle::Stderr,
                ));
            }
            out.push_str(&format_color_box(color, &header, &rows, inner));
        }
        AuditEventKind::ReadFile {
            path,
            bytes_read,
            total_bytes,
            truncated,
            is_binary,
        } => {
            out.push('\n');
            let extra = match (*truncated, *is_binary) {
                (true, true) => "truncated, binary",
                (true, false) => "truncated",
                (false, true) => "binary",
                (false, false) => "complete UTF-8",
            };
            let header = format!(
                "{} {}  {}",
                pill("READ", 2, 132, 199, true),
                path.truecolor(125, 211, 252).bold(),
                ts_styled
            );
            let rows = vec![BoxRow::plain(
                format!(
                    "File: /workspace/{}  ({}/{} bytes • {})",
                    path, bytes_read, total_bytes, extra
                ),
                LineStyle::InfoText,
            )];
            out.push_str(&format_color_box(BoxColor::Info, &header, &rows, inner));
        }
        AuditEventKind::WriteFile {
            path,
            bytes_written,
        } => {
            out.push('\n');
            let header = format!(
                "{} {}  {}",
                pill("WRITE", 16, 185, 129, false),
                path.truecolor(110, 231, 183).bold(),
                ts_styled
            );
            let rows = vec![BoxRow::plain(
                format!("Wrote {} bytes → /workspace/{}", bytes_written, path),
                LineStyle::InfoText,
            )];
            out.push_str(&format_color_box(BoxColor::Success, &header, &rows, inner));
        }
        AuditEventKind::ListDir { path, entry_count } => {
            out.push_str(&format!(
                "  {} {}  /workspace/{} ({} entries)\n",
                ts_styled,
                pill("LIST DIR", 2, 132, 199, true),
                path.bright_cyan(),
                entry_count
            ));
        }
        AuditEventKind::Search { query, match_count } => {
            out.push_str(&format!(
                "  {} {}  \"{}\" → {} match(es)\n",
                ts_styled,
                pill("SEARCH", 2, 132, 199, true),
                query.bright_cyan().bold(),
                match_count
            ));
        }
        AuditEventKind::BgStart {
            process_id,
            pid,
            command,
        } => {
            out.push('\n');
            let header = format!(
                "{} {}  {}  {}",
                pill("BG START", 79, 70, 229, true),
                format!("{} (pid {})", process_id, pid)
                    .truecolor(165, 180, 252)
                    .bold(),
                ts_styled,
                "running in background".bright_black()
            );
            let rows = vec![BoxRow::prefixed(
                format!("{} ", "&".truecolor(129, 140, 248).bold()),
                "  ",
                command,
                LineStyle::Command,
            )];
            out.push_str(&format_color_box(BoxColor::Service, &header, &rows, inner));
        }
        AuditEventKind::BgLogs {
            process_id,
            running,
            exit_code,
            logs,
        } => {
            out.push('\n');
            let status = if *running {
                "RUNNING".truecolor(134, 239, 172).bold().to_string()
            } else {
                format!("EXITED ({})", exit_code.unwrap_or(-1))
                    .truecolor(253, 224, 71)
                    .bold()
                    .to_string()
            };
            let header = format!(
                "{} {}  •  {}  {}",
                pill("BG LOGS", 79, 70, 229, true),
                process_id.truecolor(165, 180, 252).bold(),
                status,
                ts_styled
            );
            let rows: Vec<BoxRow> = logs
                .lines()
                .take(30)
                .map(|l| BoxRow::plain(l, LineStyle::Stdout))
                .collect();
            out.push_str(&format_color_box(BoxColor::Service, &header, &rows, inner));
        }
        AuditEventKind::BgStop { process_id } => {
            out.push_str(&format!(
                "  {} {}  terminated background process {}\n",
                ts_styled,
                pill("BG STOP", 245, 158, 11, false),
                process_id.yellow().bold()
            ));
        }
        AuditEventKind::BrowserAction {
            action,
            url,
            engine,
            status_code,
            title,
            text_preview,
            links,
            saved_text,
            saved_screenshot,
            duration_ms,
        } => {
            out.push('\n');
            let header = format!(
                "{} {}  {}  {}",
                pill("BROWSER", 13, 148, 136, true),
                format!("{} • {}", action.to_uppercase(), engine)
                    .truecolor(94, 234, 212)
                    .bold(),
                format!("HTTP {} • {}ms", status_code, duration_ms).bright_black(),
                ts_styled
            );
            let mut rows = vec![
                BoxRow::prefixed(
                    format!("{} ", "URL  ".truecolor(45, 212, 191).bold()),
                    "      ",
                    url,
                    LineStyle::InfoText,
                ),
                BoxRow::prefixed(
                    format!("{} ", "Title".truecolor(45, 212, 191).bold()),
                    "      ",
                    title,
                    LineStyle::Command,
                ),
            ];
            if let Some(st) = saved_text {
                rows.push(BoxRow::prefixed(
                    format!("{} ", "Saved".truecolor(74, 222, 128).bold()),
                    "      ",
                    format!("/workspace/{}", st),
                    LineStyle::DiffAdd,
                ));
            }
            if let Some(ss) = saved_screenshot {
                rows.push(BoxRow::prefixed(
                    format!("{} ", "Shot ".truecolor(74, 222, 128).bold()),
                    "      ",
                    format!("/workspace/{}", ss),
                    LineStyle::DiffAdd,
                ));
            }
            rows.push(BoxRow::plain(
                "─".repeat(inner.saturating_sub(2).min(68)),
                LineStyle::Muted,
            ));
            for line in text_preview.lines().take(24) {
                rows.push(BoxRow::plain(line, LineStyle::Stdout));
            }
            if !links.is_empty() {
                rows.push(BoxRow::plain(
                    "─".repeat(inner.saturating_sub(2).min(68)),
                    LineStyle::Muted,
                ));
                for link in links.iter().take(6) {
                    rows.push(BoxRow::prefixed(
                        format!("{} ", format!("[{}]", link.index).bright_cyan().bold()),
                        "    ",
                        format!("{}  →  {}", link.text, link.url),
                        LineStyle::Muted,
                    ));
                }
            }
            out.push_str(&format_color_box(BoxColor::Browser, &header, &rows, inner));
        }
        AuditEventKind::SnapshotSaved { name, description } => {
            out.push('\n');
            let header = format!(
                "{} {}  {}",
                pill("SNAPSHOT", 245, 158, 11, false),
                format!("Saved '{}'", name).truecolor(253, 224, 71).bold(),
                ts_styled
            );
            let rows = vec![BoxRow::plain(
                if description.is_empty() {
                    "Persisted full microVM rootfs + installed packages + /workspace".to_string()
                } else {
                    description.clone()
                },
                LineStyle::InfoText,
            )];
            out.push_str(&format_color_box(BoxColor::Diff, &header, &rows, inner));
        }
        AuditEventKind::SnapshotRestored { name } => {
            out.push('\n');
            let header = format!(
                "{} {}  {}",
                pill("SNAPSHOT", 34, 197, 94, false),
                format!("Restored '{}'", name).truecolor(134, 239, 172).bold(),
                ts_styled
            );
            let rows = vec![BoxRow::plain(
                format!("Booted microVM from persistent snapshot '{}'", name),
                LineStyle::InfoText,
            )];
            out.push_str(&format_color_box(BoxColor::Success, &header, &rows, inner));
        }
        AuditEventKind::DiffGenerated {
            changed_files,
            patch_file,
            diff,
        } => {
            out.push('\n');
            let header = format!(
                "{} {}  {}",
                pill("DIFF", 245, 158, 11, false),
                format!("{} file(s) changed", changed_files)
                    .truecolor(253, 224, 71)
                    .bold(),
                ts_styled
            );
            let mut rows = vec![BoxRow::plain(
                format!("Patch: {}", patch_file),
                LineStyle::Muted,
            )];
            for line in diff.lines().take(50) {
                let style = if line.starts_with("@@") {
                    LineStyle::DiffHunk
                } else if line.starts_with('+') && !line.starts_with("+++") {
                    LineStyle::DiffAdd
                } else if line.starts_with('-') && !line.starts_with("---") {
                    LineStyle::DiffDel
                } else if line.starts_with("diff --git") {
                    LineStyle::DiffHeader
                } else {
                    LineStyle::Muted
                };
                rows.push(BoxRow::plain(line, style));
            }
            if diff.lines().count() > 50 {
                rows.push(BoxRow::plain(
                    "... (run `krunbox apply` to inspect full diff)",
                    LineStyle::Muted,
                ));
            }
            out.push_str(&format_color_box(BoxColor::Diff, &header, &rows, inner));
        }
        AuditEventKind::VmResetStart => {
            out.push_str(&format!(
                "  {} {}  destroying ephemeral microVM and booting fresh instance...\n",
                ts_styled,
                pill("RESET", 245, 158, 11, false)
            ));
        }
        AuditEventKind::VmResetDone => {
            out.push_str(&format!(
                "  {} {}  fresh microVM online\n",
                ts_styled,
                pill("RESET", 34, 197, 94, false)
            ));
        }
        AuditEventKind::ToolError { tool, message } => {
            out.push('\n');
            let header = format!(
                "{} {}  {}",
                pill("ERROR", 239, 68, 68, true),
                tool.truecolor(252, 165, 165).bold(),
                ts_styled
            );
            let rows = vec![BoxRow::plain(message, LineStyle::ErrorText)];
            out.push_str(&format_color_box(BoxColor::Error, &header, &rows, inner));
        }
        AuditEventKind::SessionEnded => {
            out.push_str(&format!(
                "\n  {} {}  MCP client disconnected; microVM destroyed.\n\n",
                ts_styled,
                pill("ENDED", 71, 85, 105, true)
            ));
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_uniform_box_width(rendered: &str) {
        let box_lines: Vec<&str> = rendered
            .lines()
            .filter(|l| !l.trim().is_empty())
            .collect();
        assert!(box_lines.len() >= 3, "expected box lines:\n{}", rendered);
        let expected = visible_width(box_lines[0]);
        for (i, line) in box_lines.iter().enumerate() {
            assert_eq!(
                visible_width(line),
                expected,
                "line {} overflowed/misaligned (got {}, expected {}):\n{}",
                i,
                visible_width(line),
                expected,
                rendered
            );
        }
    }

    #[test]
    fn diff_box_wraps_long_added_lines_without_overflow() {
        let ev = AuditEvent {
            ts_epoch_ms: 1_700_000_000_000,
            session_id: "s1".to_string(),
            kind: AuditEventKind::DiffGenerated {
                changed_files: 1,
                patch_file: "/home/user/.local/share/krunbox/state/latest.patch".to_string(),
                diff: "diff --git a/example_site.txt b/example_site.txt\n\
                       @@ -0,0 +1,2 @@\n\
                       +Example Domain\n\
                       +This domain is for use in documentation examples without needing permission. This is not a service; avoid relying on it for testing and monitoring purposes.\n"
                    .to_string(),
            },
        };
        let rendered = format_event(&ev, 74);
        assert_uniform_box_width(&rendered);
    }

    #[test]
    fn exec_and_result_boxes_wrap_long_lines_cleanly() {
        let cmd_ev = AuditEvent {
            ts_epoch_ms: 1_700_000_000_000,
            session_id: "s1".to_string(),
            kind: AuditEventKind::ExecStart {
                command: "curl -sSL --doh-url https://1.1.1.1/dns-query https://example.com -o /tmp/page.html && python3 -c 'print(\"hello from a very long single line command\")'".to_string(),
                timeout_secs: 30,
            },
        };
        assert_uniform_box_width(&format_event(&cmd_ev, 74));

        let res_ev = AuditEvent {
            ts_epoch_ms: 1_700_000_000_000,
            session_id: "s1".to_string(),
            kind: AuditEventKind::ExecDone {
                command: "test".to_string(),
                exit_code: 1,
                stdout: "a".repeat(200),
                stderr: "error: ".to_string() + &"very long stderr message ".repeat(10),
                duration_ms: 42,
                timed_out: false,
            },
        };
        assert_uniform_box_width(&format_event(&res_ev, 74));
    }

    #[test]
    fn browser_and_snapshot_boxes_align_without_overflow() {
        let browse_ev = AuditEvent {
            ts_epoch_ms: 1_700_000_000_000,
            session_id: "s1".to_string(),
            kind: AuditEventKind::BrowserAction {
                action: "open".to_string(),
                url: "https://example.com/very/long/path/that/should/wrap/cleanly/inside/the/browser/box".to_string(),
                engine: "http-dom".to_string(),
                status_code: 200,
                title: "Example Domain — Documentation".to_string(),
                text_preview: "This domain is for use in documentation examples without needing permission. This is not a service; avoid relying on it for testing and monitoring purposes.".to_string(),
                links: vec![crate::vm::browser::BrowserLink {
                    index: 1,
                    text: "More information".to_string(),
                    url: "https://www.iana.org/domains/example".to_string(),
                }],
                saved_text: Some("example_site.txt".to_string()),
                saved_screenshot: None,
                duration_ms: 310,
            },
        };
        assert_uniform_box_width(&format_event(&browse_ev, 74));

        let snap_ev = AuditEvent {
            ts_epoch_ms: 1_700_000_000_000,
            session_id: "s1".to_string(),
            kind: AuditEventKind::SnapshotSaved {
                name: "dev-tools".to_string(),
                description: "Alpine + jq + headless browser ready".to_string(),
            },
        };
        assert_uniform_box_width(&format_event(&snap_ev, 74));
    }
}
