//! Read-only live Security & Strawberry Toolbox Dashboard sub-terminal (`krunbox dashboard`).
//!
//! Displays real-time severity counts, the 15-tool `strawberry` matrix, and prioritized
//! patch findings in the exact `krunbox` rounded-box visual style — never executes commands.

use std::fs;
use std::io::{self, Write};
use std::time::Duration;

use anyhow::Result;
use owo_colors::OwoColorize;
use unicode_width::UnicodeWidthChar;

use crate::cli::DashboardArgs;
use crate::config::KrunboxPaths;
use crate::dashboard::{DashboardState, STRAWBERRY_TOOLS};
use crate::ui::visible_width;

struct DashboardPidGuard {
    pid_path: std::path::PathBuf,
    pid: u32,
}

impl DashboardPidGuard {
    fn acquire(paths: &KrunboxPaths) -> Self {
        let pid_path = paths.dashboard_pid_path();
        let pid = std::process::id();
        let _ = fs::write(&pid_path, format!("{}\n", pid));
        let _ = fs::remove_file(paths.state_dir().join("dashboard.launching"));
        Self { pid_path, pid }
    }
}

impl Drop for DashboardPidGuard {
    fn drop(&mut self) {
        if let Ok(raw) = fs::read_to_string(&self.pid_path) {
            if raw.trim() == self.pid.to_string() {
                let _ = fs::remove_file(&self.pid_path);
            }
        }
    }
}

pub async fn run(paths: &KrunboxPaths, args: &DashboardArgs) -> Result<()> {
    paths.ensure_base_dirs()?;
    let _pid_guard = if !args.once {
        Some(DashboardPidGuard::acquire(paths))
    } else {
        None
    };

    let state_path = paths.dashboard_state_path();
    let mut last_rendered = String::new();

    loop {
        let state = DashboardState::load(&state_path)
            .unwrap_or_else(|| DashboardState::new_session(2, 1024));
        let inner = detect_inner_width();
        let frame = render_dashboard_frame(&state, inner);

        if args.once {
            print!("{}", frame);
            return Ok(());
        }

        if frame != last_rendered {
            // Clean full-screen in-place redraw (read-only live dashboard).
            print!("\x1b[2J\x1b[H{}", frame);
            let _ = io::stdout().flush();
            last_rendered = frame;
        }

        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
            _ = tokio::signal::ctrl_c() => {
                println!();
                return Ok(());
            }
        }
    }
}

fn detect_inner_width() -> usize {
    #[cfg(unix)]
    {
        let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) };
        if rc == 0 && ws.ws_col >= 44 {
            return (ws.ws_col as usize).saturating_sub(6).clamp(54, 108);
        }
    }
    78
}

fn pill(label: &str, r: u8, g: u8, b: u8, light_text: bool) -> String {
    let text = format!(" {} ", label);
    if light_text {
        format!("{}", text.truecolor(255, 255, 255).on_truecolor(r, g, b).bold())
    } else {
        format!("{}", text.truecolor(10, 15, 28).on_truecolor(r, g, b).bold())
    }
}

fn border_rgb(s: &str, r: u8, g: u8, b: u8) -> String {
    format!("{}", s.truecolor(r, g, b))
}

fn draw_box(rgb: (u8, u8, u8), header: &str, lines: &[String], inner: usize) -> String {
    let inner = inner.max(visible_width(header) + 4);
    let mut out = String::new();
    let h_vis = visible_width(header);
    let right_dashes = (inner + 2).saturating_sub(h_vis + 3);
    out.push_str(&format!(
        "  {} {} {}\n",
        border_rgb("╭─", rgb.0, rgb.1, rgb.2),
        header,
        border_rgb(&format!("{}╮", "─".repeat(right_dashes)), rgb.0, rgb.1, rgb.2)
    ));

    for line in lines {
        let vis = visible_width(line);
        let pad = inner.saturating_sub(vis);
        out.push_str(&format!(
            "  {} {}{} {}\n",
            border_rgb("│", rgb.0, rgb.1, rgb.2),
            line,
            " ".repeat(pad),
            border_rgb("│", rgb.0, rgb.1, rgb.2)
        ));
    }

    out.push_str(&format!(
        "  {}\n",
        border_rgb(&format!("╰{}╯", "─".repeat(inner + 2)), rgb.0, rgb.1, rgb.2)
    ));
    out
}

fn truncate_cells(s: &str, max_cells: usize) -> String {
    let mut out = String::new();
    let mut w = 0usize;
    for ch in s.chars() {
        if ch.is_control() {
            continue;
        }
        let cw = UnicodeWidthChar::width(ch).unwrap_or(0);
        if w + cw > max_cells.saturating_sub(1) {
            out.push('…');
            return out;
        }
        out.push(ch);
        w += cw;
    }
    out
}

/// Render the entire read-only dashboard frame with uniform zero-overflow borders.
pub fn render_dashboard_frame(state: &DashboardState, inner: usize) -> String {
    let mut out = String::new();
    out.push('\n');

    // 1. Header / Overview Card (Cyan)
    let status_pill = if state.session_active {
        pill("ACTIVE", 34, 197, 94, false)
    } else {
        pill("IDLE", 71, 85, 105, true)
    };
    let header = format!(
        "{} {}  {}",
        pill("DASHBOARD", 14, 116, 144, true),
        "KRUNBOX • STRAWBERRY APPSEC".truecolor(103, 232, 249).bold(),
        status_pill
    );
    let target_disp = truncate_cells(&state.target, inner.saturating_sub(14));
    let action_disp = truncate_cells(&state.last_action, inner.saturating_sub(14));
    let overview_lines = vec![
        format!(
            "{:<11} {}",
            "Target".bright_black(),
            target_disp.truecolor(248, 250, 252).bold()
        ),
        format!(
            "{:<11} {} vCPU • {} MiB RAM • {} command(s) run",
            "MicroVM".bright_black(),
            state.vcpus.to_string().bright_cyan().bold(),
            state.ram_mib.to_string().bright_cyan().bold(),
            state.total_commands.to_string().bright_green().bold()
        ),
        format!(
            "{:<11} {}",
            "Activity".bright_black(),
            action_disp.truecolor(216, 180, 254)
        ),
    ];
    out.push_str(&draw_box((34, 211, 238), &header, &overview_lines, inner));

    // 2. Severity Scoreboard + Progress Card (Violet)
    let (crit, high, med, low, info) = state.severity_counts();
    let done_count = STRAWBERRY_TOOLS
        .iter()
        .filter(|t| state.tools.get(**t).map(|s| s.done).unwrap_or(false))
        .count();
    let total_tools = STRAWBERRY_TOOLS.len();
    let bar_w = 22usize;
    let filled = (done_count * bar_w) / total_tools.max(1);
    let bar = format!(
        "{}{}",
        "━".repeat(filled).truecolor(74, 222, 128),
        "─".repeat(bar_w.saturating_sub(filled)).bright_black()
    );

    let score_header = format!(
        "{} {}",
        pill("SCOREBOARD", 124, 58, 237, true),
        format!("{}/{} tools completed", done_count, total_tools)
            .truecolor(216, 180, 254)
            .bold()
    );
    let score_lines = vec![
        format!(
            "{} {}  {} {}  {} {}  {} {}  {} {}",
            pill("CRIT", 239, 68, 68, true),
            crit.to_string().truecolor(252, 165, 165).bold(),
            pill("HIGH", 234, 88, 12, true),
            high.to_string().truecolor(253, 186, 116).bold(),
            pill("MED", 245, 158, 11, false),
            med.to_string().truecolor(253, 224, 71).bold(),
            pill("LOW", 56, 189, 248, false),
            low.to_string().truecolor(125, 211, 252).bold(),
            pill("INFO", 71, 85, 105, true),
            info.to_string().bright_black().bold(),
        ),
        format!(
            "{:<11} [{}] {:>2}/{} strawberry tools",
            "Progress".bright_black(),
            bar,
            done_count,
            total_tools
        ),
    ];
    out.push_str(&draw_box((192, 132, 252), &score_header, &score_lines, inner));

    // 3. Strawberry Toolbox Matrix (Teal — sleek 2-column grid for all 28 tools)
    let matrix_header = format!(
        "{} {}",
        pill("STRAWBERRY", 13, 148, 136, true),
        "AppSec & DevSecOps Toolbox".truecolor(94, 234, 212).bold()
    );
    let mut matrix_lines = Vec::new();
    let format_cell = |tool: &str, col_w: usize| -> String {
        let name_w = 16usize;
        let sum_w = col_w.saturating_sub(2 + name_w + 1);
        let status = state.tools.get(tool);
        let raw_name = format!("{:<width$}", tool, width = name_w);
        let cell = match status {
            Some(st) if st.done => format!(
                "{} {} {}",
                "✓".truecolor(74, 222, 128).bold(),
                raw_name.truecolor(248, 250, 252).bold(),
                truncate_cells(&st.summary, sum_w).truecolor(134, 239, 172)
            ),
            _ => format!(
                "{} {} {}",
                "○".bright_black(),
                raw_name.bright_black(),
                truncate_cells("ready", sum_w).bright_black()
            ),
        };
        let pad = col_w.saturating_sub(visible_width(&cell));
        format!("{}{}", cell, " ".repeat(pad))
    };

    if inner >= 72 {
        let col_w = (inner.saturating_sub(3)) / 2;
        let half = STRAWBERRY_TOOLS.len().div_ceil(2);
        for row in 0..half {
            let left = format_cell(STRAWBERRY_TOOLS[row], col_w);
            let right = if row + half < STRAWBERRY_TOOLS.len() {
                format_cell(STRAWBERRY_TOOLS[row + half], col_w)
            } else {
                " ".repeat(col_w)
            };
            matrix_lines.push(format!("{} {} {}", left, "│".bright_black(), right));
        }
    } else {
        for &tool in STRAWBERRY_TOOLS {
            matrix_lines.push(format_cell(tool, inner));
        }
    }
    out.push_str(&draw_box((45, 212, 191), &matrix_header, &matrix_lines, inner));

    // 4. Prioritized Findings & Patch Queue (Amber / Red)
    let findings_rgb = if crit > 0 || high > 0 {
        (248, 113, 113)
    } else if med > 0 {
        (251, 191, 36)
    } else {
        (74, 222, 128)
    };
    let findings_header = format!(
        "{} {}",
        pill("FINDINGS", findings_rgb.0, findings_rgb.1, findings_rgb.2, crit > 0 || high > 0),
        format!("{} issue(s) to configure / patch", state.findings.len())
            .truecolor(248, 250, 252)
            .bold()
    );
    let mut finding_lines = Vec::new();
    if state.findings.is_empty() {
        let empty_msg = truncate_cells(
            "✓ No security misconfigurations reported yet. Run `strawberry audit <url>`.",
            inner,
        );
        finding_lines.push(format!("{}", empty_msg.truecolor(134, 239, 172)));
    } else {
        for f in state.findings.iter().take(10) {
            let sev_badge = match f.severity.to_ascii_lowercase().as_str() {
                "critical" => pill("CRIT", 239, 68, 68, true),
                "high" => pill("HIGH", 234, 88, 12, true),
                "medium" => pill("MED ", 245, 158, 11, false),
                "low" => pill("LOW ", 56, 189, 248, false),
                _ => pill("INFO", 71, 85, 105, true),
            };
            let prefix_w = visible_width(&sev_badge) + 1 + f.tool.len() + 2 + 1;
            let title_budget = inner.saturating_sub(prefix_w);
            let title_str = truncate_cells(&f.title, title_budget);
            finding_lines.push(format!(
                "{} {} {}",
                sev_badge,
                format!("[{}]", f.tool).bright_black(),
                title_str.truecolor(248, 250, 252).bold()
            ));
            let patch_str = truncate_cells(&f.patch, inner.saturating_sub(11));
            finding_lines.push(format!(
                "        {} {}",
                "↳".bright_black(),
                patch_str.truecolor(148, 163, 184)
            ));
        }
        if state.findings.len() > 10 {
            finding_lines.push(format!(
                "{}",
                format!(
                    "... +{} more findings (see `strawberry report`)",
                    state.findings.len() - 10
                )
                .bright_black()
            ));
        }
    }
    out.push_str(&draw_box(findings_rgb, &findings_header, &finding_lines, inner));

    out.push_str(&format!(
        "  {}\n",
        "Read-Only Live Dashboard • Spawned by krunbox • Press Ctrl-C to close".bright_black()
    ));

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dashboard::{DashboardFinding, StrawberryDashboardEvent};

    #[test]
    fn dashboard_frame_has_uniform_box_widths_without_overflow() {
        // 1. Empty initial state must also have strictly uniform box widths
        let empty_state = DashboardState::new_session(2, 2048);
        let empty_rendered = render_dashboard_frame(&empty_state, 66);
        let empty_lines: Vec<&str> = empty_rendered
            .lines()
            .filter(|l| l.contains('╭') || l.contains('│') || l.contains('╰'))
            .collect();
        let empty_expected = visible_width(empty_lines[0]);
        for (i, l) in empty_lines.iter().enumerate() {
            assert_eq!(visible_width(l), empty_expected, "empty dashboard line {} overflowed", i);
        }

        // 2. Populated state with long tool names (`tech-fingerprint`) must never overflow
        let mut state = DashboardState::new_session(2, 2048);
        state.apply_strawberry_event(StrawberryDashboardEvent {
            tool: "tech-fingerprint".to_string(),
            target: "https://mathematica.vercel.app".to_string(),
            summary: "Vercel Edge • 1 disclosure".to_string(),
            findings: vec![DashboardFinding {
                severity: "high".to_string(),
                tool: "tech-fingerprint".to_string(),
                title: "Missing Content-Security-Policy header on root document with a very long title".to_string(),
                detail: "No CSP".to_string(),
                patch: "Add a strict Content-Security-Policy header in vercel.json with default-src 'self' and frame-ancestors 'none'".to_string(),
            }],
        });

        let rendered = render_dashboard_frame(&state, 76);
        let box_lines: Vec<&str> = rendered
            .lines()
            .filter(|l| l.contains('╭') || l.contains('│') || l.contains('╰'))
            .collect();
        assert!(box_lines.len() >= 20);
        let expected = visible_width(box_lines[0]);
        for (i, l) in box_lines.iter().enumerate() {
            assert_eq!(
                visible_width(l),
                expected,
                "dashboard line {} width mismatch (got {}, expected {}):\n{}",
                i,
                visible_width(l),
                expected,
                rendered
            );
        }
    }
}
