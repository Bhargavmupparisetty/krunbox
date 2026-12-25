use std::time::Duration;

use figlet_rs::FIGfont;
use indicatif::{ProgressBar, ProgressStyle};
use owo_colors::OwoColorize;
use unicode_width::UnicodeWidthStr;

/// Render and print the crisp `KRUNBOX` Figlet ASCII banner to `stdout`.
///
/// NOTE: Never invoke this during `krunbox mcp` or `krunbox _vm-worker`!
pub fn print_banner() {
    let banner = render_banner_lines();
    println!();
    for (idx, line) in banner.iter().enumerate() {
        if idx < 2 {
            println!("  {}", line.bright_cyan().bold());
        } else {
            println!("  {}", line.cyan());
        }
    }
    println!(
        "  {}  {}",
        format!("v{}", env!("CARGO_PKG_VERSION"))
            .black()
            .on_bright_cyan()
            .bold(),
        "Hardware-Isolated MicroVM MCP Sandbox  •  Terminal Computer for AI Agents".bright_black()
    );
    println!();
}

fn render_banner_lines() -> Vec<String> {
    if let Ok(font) = FIGfont::standard() {
        if let Some(figure) = font.convert("KRUNBOX") {
            let rendered = figure.to_string();
            let lines: Vec<String> = rendered
                .lines()
                .map(|l| l.trim_end().to_string())
                .filter(|l| !l.trim().is_empty())
                .collect();
            if !lines.is_empty() {
                return lines;
            }
        }
    }
    vec![
        " _  __ ____  _   _ _   _ ____   _____  __".to_string(),
        "| |/ /|  _ \\| | | | \\ | | __ ) / _ \\ \\/ /".to_string(),
        "| ' / | |_) | | | |  \\| |  _ \\| | | \\  / ".to_string(),
        "| . \\ |  _ <| |_| | |\\  | |_) | |_| /  \\ ".to_string(),
        "|_|\\_\\|_| \\_\\\\___/|_| \\_|____/ \\___/_/\\_\\".to_string(),
    ]
}

/// Print a styled section heading.
pub fn print_section(title: &str) {
    println!("  {} {}", "▸".bright_cyan().bold(), title.bold());
}

/// Print a passing diagnostic/status item (bright green `✓`).
pub fn print_check_pass(label: &str, detail: &str) {
    println!(
        "    {} {:<22} {}",
        "✓".bright_green().bold(),
        label.bold(),
        detail.bright_green()
    );
}

/// Print a warning diagnostic/status item (amber/yellow `!`).
pub fn print_check_warn(label: &str, detail: &str) {
    println!(
        "    {} {:<22} {}",
        "!".yellow().bold(),
        label.bold(),
        detail.yellow()
    );
}

/// Print a failing/blocked diagnostic/status item (red `✗`).
pub fn print_check_fail(label: &str, detail: &str) {
    println!(
        "    {} {:<22} {}",
        "✗".bright_red().bold(),
        label.bold(),
        detail.bright_red()
    );
}

/// Print a dim metadata/hint line.
pub fn print_hint(msg: &str) {
    println!("      {} {}", "↳".bright_black(), msg.bright_black());
}

/// Create a sleek cyan Braille spinner for indeterminate operations.
pub fn spinner(message: impl Into<String>) -> ProgressBar {
    let pb = ProgressBar::new_spinner();
    pb.set_style(
        ProgressStyle::with_template("    {spinner:.cyan.bold} {msg}")
            .unwrap_or_else(|_| ProgressStyle::default_spinner())
            .tick_strings(&["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏", "✓"]),
    );
    pb.set_message(message.into());
    pb.enable_steady_tick(Duration::from_millis(80));
    pb
}

/// Create a styled download progress bar.
pub fn download_progress_bar(total_bytes: u64, message: impl Into<String>) -> ProgressBar {
    let pb = ProgressBar::new(total_bytes);
    pb.set_style(
        ProgressStyle::with_template(
            "    {spinner:.cyan.bold} {msg}\n      [{bar:36.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, ETA {eta})",
        )
        .unwrap_or_else(|_| ProgressStyle::default_bar())
        .progress_chars("━╸─"),
    );
    pb.set_message(message.into());
    pb.enable_steady_tick(Duration::from_millis(100));
    pb
}

/// Create a styled item-count progress bar (e.g., package downloads).
pub fn count_progress_bar(total: u64, message: impl Into<String>) -> ProgressBar {
    let pb = ProgressBar::new(total);
    pb.set_style(
        ProgressStyle::with_template(
            "    {spinner:.cyan.bold} {msg} [{bar:28.cyan/blue}] {pos}/{len}",
        )
        .unwrap_or_else(|_| ProgressStyle::default_bar())
        .progress_chars("━╸─"),
    );
    pb.set_message(message.into());
    pb.enable_steady_tick(Duration::from_millis(100));
    pb
}

/// Visual tone for a value cell inside a [`StatusCard`].
#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
pub enum Tone {
    Accent,
    Good,
    Warn,
    Error,
    Muted,
    Normal,
}

/// Unicode box-drawing card (`╭─╮`, `│`, `╰─╯`) for VM specs & summaries.
pub struct StatusCard {
    title: String,
    rows: Vec<(String, String, Tone)>,
}

impl StatusCard {
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            rows: Vec::new(),
        }
    }

    pub fn row(mut self, key: impl Into<String>, value: impl Into<String>, tone: Tone) -> Self {
        self.rows.push((key.into(), value.into(), tone));
        self
    }

    pub fn render(&self) -> String {
        let key_width = self
            .rows
            .iter()
            .map(|(k, _, _)| visible_width(k))
            .max()
            .unwrap_or(10)
            .max(12);

        let content_width = self
            .rows
            .iter()
            .map(|(_, v, _)| key_width + 3 + visible_width(v))
            .max()
            .unwrap_or(40)
            .max(visible_width(&self.title) + 4)
            .max(54);

        let mut out = String::new();

        // Top border: ╭─ Title ──────╮
        let title_visible = visible_width(&self.title);
        let right_dashes = (content_width + 2).saturating_sub(title_visible + 3);
        out.push_str(&format!(
            "  {} {} {}\n",
            "╭─".cyan(),
            self.title.bright_cyan().bold(),
            format!("{}╮", "─".repeat(right_dashes)).cyan()
        ));

        // Body rows
        for (key, val, tone) in &self.rows {
            let key_pad = key_width.saturating_sub(visible_width(key));
            let row_visible = key_width + 3 + visible_width(val);
            let right_pad = content_width.saturating_sub(row_visible);
            let styled_val = match tone {
                Tone::Accent => format!("{}", val.bright_cyan()),
                Tone::Good => format!("{}", val.bright_green().bold()),
                Tone::Warn => format!("{}", val.yellow().bold()),
                Tone::Error => format!("{}", val.bright_red().bold()),
                Tone::Muted => format!("{}", val.bright_black()),
                Tone::Normal => val.clone(),
            };
            out.push_str(&format!(
                "  {} {}{}   {}{} {}\n",
                "│".cyan(),
                key.bright_black(),
                " ".repeat(key_pad),
                styled_val,
                " ".repeat(right_pad),
                "│".cyan()
            ));
        }

        // Bottom border: ╰──────────────╯
        out.push_str(&format!(
            "  {}\n",
            format!("╰{}╯", "─".repeat(content_width + 2)).cyan()
        ));

        out
    }

    pub fn print(&self) {
        print!("{}", self.render());
    }
}

/// Strip ANSI CSI escape sequences and compute terminal display width.
pub fn visible_width(s: &str) -> usize {
    let stripped = strip_ansi(s);
    UnicodeWidthStr::width(stripped.as_str())
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for next in chars.by_ref() {
                if ('@'..='~').contains(&next) {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_ansi_preserves_plain_text_width() {
        let styled = format!("{}", "hello".bright_green().bold());
        assert_eq!(visible_width(&styled), 5);
        assert_eq!(visible_width("plain text"), 10);
    }

    #[test]
    fn status_card_borders_have_uniform_visible_width() {
        let card = StatusCard::new("VM Specification")
            .row("vCPU / RAM", "2 vCPU  •  1024 MiB", Tone::Accent)
            .row("Isolation", "Hardware MicroVM", Tone::Good)
            .row("Network", "NAT + LAN Blocked", Tone::Warn);

        let rendered = card.render();
        let widths: Vec<usize> = rendered.lines().map(visible_width).collect();
        assert!(widths.len() >= 5);
        let first = widths[0];
        for (i, w) in widths.iter().enumerate() {
            assert_eq!(*w, first, "line {} width mismatch:\n{}", i, rendered);
        }
    }
}
