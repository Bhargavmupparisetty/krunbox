mod audit;
mod cli;
mod commands;
mod config;
mod dashboard;
mod ui;
mod vm;

use anyhow::Result;
use clap::Parser;
use cli::{Cli, Commands};
use config::{KrunboxPaths, VmSpecSummary};
use ui::{StatusCard, Tone};

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let paths = KrunboxPaths::resolve(cli.data_dir.clone());
    let show_banner = !cli.no_banner;

    match cli.command {
        None => {
            if show_banner {
                ui::print_banner();
            }
            print_overview(&paths);
            Ok(())
        }
        Some(Commands::Doctor) => commands::doctor::run(&paths, show_banner),
        Some(Commands::Init(args)) => commands::init::run(&paths, &args, show_banner).await,
        Some(Commands::Mcp(args)) => {
            // CRITICAL MCP STDIO RULE:
            // NEVER write banners, spinners, or logs to stdout in `krunbox mcp`.
            // All diagnostic logs go strictly to stderr, and only under `--verbose`.
            commands::mcp::run(&paths, &args, cli.verbose).await
        }
        Some(Commands::Watch(args)) => commands::watch::run(&paths, &args, show_banner).await,
        Some(Commands::Dashboard(args)) => commands::dashboard::run(&paths, &args).await,
        Some(Commands::Shell(args)) => {
            commands::shell::run(&paths, &args, show_banner, cli.verbose).await
        }
        Some(Commands::Apply(args)) => commands::apply::run(&paths, &args, show_banner),
        Some(Commands::Snapshot(args)) => commands::snapshot::run(&paths, &args, show_banner),
        Some(Commands::VmWorker(args)) => {
            // Internal subprocess: never emit banners to stdout.
            vm::worker::run_worker(&args, cli.verbose)
        }
    }
}

fn print_overview(paths: &KrunboxPaths) {
    let vm = VmSpecSummary::default();
    let rootfs_status = match paths.load_rootfs_metadata() {
        Some(meta) => format!("Ready (Alpine {} / {})", meta.alpine_version, meta.arch),
        None => "Not initialized — run `krunbox init`".to_string(),
    };
    let tone = if paths.load_rootfs_metadata().is_some() {
        Tone::Good
    } else {
        Tone::Warn
    };

    StatusCard::new("MicroVM Sandbox Overview")
        .row(
            "Default VM",
            format!("{} vCPU  •  {} MiB RAM", vm.vcpus, vm.ram_mib),
            Tone::Accent,
        )
        .row("Isolation", vm.isolation_mode, Tone::Good)
        .row("Network", vm.network_policy, Tone::Accent)
        .row("Rootfs", rootfs_status, tone)
        .print();
    println!();

    ui::print_section("Quick Commands");
    println!();
    ui::print_check_pass(
        "krunbox doctor",
        "Check KVM/HVF/WHP, libkrun, and rootfs readiness",
    );
    ui::print_check_pass("krunbox init", "Download Alpine rootfs & inject krunbox-guest");
    ui::print_check_pass(
        "krunbox shell",
        "Drop into an isolated microVM terminal computer",
    );
    ui::print_check_pass("krunbox mcp", "Start pure JSON-RPC 2.0 MCP server over stdio");
    ui::print_check_pass(
        "krunbox watch",
        "Watch live LLM commands, browser views, and diffs in real time",
    );
    ui::print_check_pass(
        "krunbox snapshot",
        "List or delete persistent microVM OS snapshots",
    );
    ui::print_check_pass(
        "krunbox apply",
        "Review sandbox diff & apply to host repo",
    );
    println!();
}
