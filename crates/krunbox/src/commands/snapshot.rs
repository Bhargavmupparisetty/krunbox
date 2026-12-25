use anyhow::Result;

use crate::cli::{SnapshotArgs, SnapshotSubcommand};
use crate::config::KrunboxPaths;
use crate::ui::{self, StatusCard, Tone};
use crate::vm::snapshot::{delete_snapshot, list_snapshots};

pub fn run(paths: &KrunboxPaths, args: &SnapshotArgs, show_banner: bool) -> Result<()> {
    if show_banner {
        ui::print_banner();
    }

    match &args.action {
        SnapshotSubcommand::List => {
            let snaps = list_snapshots(paths)?;
            StatusCard::new("Saved MicroVM OS Snapshots")
                .row(
                    "Directory",
                    paths.snapshots_dir().display().to_string(),
                    Tone::Muted,
                )
                .row("Count", format!("{} snapshot(s)", snaps.len()), Tone::Accent)
                .print();
            println!();

            if snaps.is_empty() {
                ui::print_check_warn("No Snapshots", "no OS snapshots saved yet");
                ui::print_hint(
                    "Ask your LLM to call `sandbox_snapshot_save`, then boot with `krunbox shell --snapshot <name>`.",
                );
            } else {
                ui::print_section("Snapshots");
                println!();
                for s in &snaps {
                    let desc = if s.description.is_empty() {
                        "(no description)".to_string()
                    } else {
                        s.description.clone()
                    };
                    ui::print_check_pass(&s.name, &desc);
                }
            }
            println!();
            Ok(())
        }
        SnapshotSubcommand::Delete { name } => {
            delete_snapshot(paths, name)?;
            ui::print_check_pass("Snapshot Deleted", &format!("removed '{}'", name));
            println!();
            Ok(())
        }
    }
}
