use std::fs;
use std::io::Cursor;
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};
use flate2::read::GzDecoder;
use krunbox_proto::{VSOCK_DNS_PORT, VSOCK_PORT};
use owo_colors::OwoColorize;

use crate::cli::ShellArgs;
use crate::config::KrunboxPaths;
use crate::ui::{self, StatusCard, Tone};
use crate::vm::dns::{HostDnsServer, HostHttpProxy};
use crate::vm::manager::{
    apply_sanitized_worker_env, clone_ephemeral_rootfs, next_session_id, VmSession,
};
use crate::vm::snapshot::snapshot_rootfs_dir;
use crate::vm::sync::build_sync_tar_gz;

pub async fn run(
    paths: &KrunboxPaths,
    args: &ShellArgs,
    show_banner: bool,
    verbose: bool,
) -> Result<()> {
    if let Some(cmd) = &args.exec {
        return run_oneshot_exec(paths, args, cmd, verbose).await;
    }

    run_interactive_shell(paths, args, show_banner, verbose).await
}

/// Boot a full daemon microVM (`krunbox-guest` over `AF_VSOCK:5000`), optionally sync the
/// current working directory via airlock tar, execute `command`, print output, and clean up.
async fn run_oneshot_exec(
    paths: &KrunboxPaths,
    args: &ShellArgs,
    command: &str,
    verbose: bool,
) -> Result<()> {
    let mut session = if let Some(snap) = &args.snapshot {
        let snap_rootfs = snapshot_rootfs_dir(paths, snap)?;
        VmSession::spawn_from_rootfs(paths, &snap_rootfs, args.vcpus, args.ram_mib, verbose).await?
    } else {
        VmSession::spawn(paths, args.vcpus, args.ram_mib, verbose).await?
    };
    let mut client = session.connect().await?;

    if args.sync {
        let cwd = std::env::current_dir()?;
        let archive = build_sync_tar_gz(&cwd, &[".".to_string()], &[])?;
        client.sync_in(&archive.bytes, true, true).await?;
    }

    let result = client.exec(command, args.timeout_secs).await?;
    print!("{}", result.stdout);
    eprint!("{}", result.stderr);

    session.shutdown();

    if result.exit_code != 0 {
        std::process::exit(result.exit_code);
    }
    Ok(())
}

/// Drop the user directly into an interactive hardware-isolated Alpine Linux microVM shell.
async fn run_interactive_shell(
    paths: &KrunboxPaths,
    args: &ShellArgs,
    show_banner: bool,
    verbose: bool,
) -> Result<()> {
    let base_rootfs = if let Some(snap) = &args.snapshot {
        snapshot_rootfs_dir(paths, snap)?
    } else {
        paths.rootfs_dir()
    };
    if !base_rootfs.is_dir() {
        bail!(
            "Alpine rootfs not initialized at {}. Run `krunbox init` first.",
            base_rootfs.display()
        );
    }

    if show_banner {
        ui::print_banner();
    }

    let session_id = next_session_id();
    let ephemeral_rootfs = std::env::temp_dir().join(format!("krunbox-shell-{}", session_id));
    let dummy_sock = std::env::temp_dir().join(format!("krunbox-shell-{}.sock", session_id));
    let dns_sock = std::env::temp_dir().join(format!("krunbox-shell-{}-dns.sock", session_id));

    let sp = ui::spinner("Cloning ephemeral microVM rootfs...");
    clone_ephemeral_rootfs(&base_rootfs, &ephemeral_rootfs)?;
    sp.finish_and_clear();
    let mut dns_server = HostDnsServer::start(dns_sock)?;
    let mut http_proxy = HostHttpProxy::start().await?;

    let sync_summary = if args.sync {
        let sp = ui::spinner("Syncing workspace via airlock (excluding secrets & hooks)...");
        let cwd = std::env::current_dir()?;
        let archive = build_sync_tar_gz(&cwd, &[".".to_string()], &[])?;
        let ws = ephemeral_rootfs.join("workspace");
        fs::create_dir_all(&ws)?;
        let dec = GzDecoder::new(Cursor::new(&archive.bytes));
        tar::Archive::new(dec).unpack(&ws)?;
        sp.finish_and_clear();
        format!(
            "Synced {} files ({} excluded)",
            archive.files_included, archive.files_excluded
        )
    } else {
        "Clean ephemeral /workspace (pass `--sync` to copy project)".to_string()
    };

    StatusCard::new("Interactive MicroVM Shell")
        .row(
            "Resources",
            format!("{} vCPU  •  {} MiB RAM", args.vcpus, args.ram_mib),
            Tone::Accent,
        )
        .row("Isolation", "Hardware MicroVM (Ephemeral Rootfs)", Tone::Good)
        .row("Workspace", sync_summary, Tone::Normal)
        .row("Session ID", session_id.clone(), Tone::Muted)
        .print();
    println!();
    println!(
        "  {} {}",
        "ENTERING VM".black().on_bright_cyan().bold(),
        "Type `exit` or press Ctrl-D to terminate and destroy the microVM.".bright_black()
    );
    println!();

    let exe = std::env::current_exe().context("failed to locate krunbox executable")?;
    let mut cmd = Command::new(&exe);
    if verbose {
        cmd.arg("--verbose");
    }
    cmd.arg("_vm-worker")
        .arg("--rootfs")
        .arg(&ephemeral_rootfs)
        .arg("--vsock-socket")
        .arg(&dummy_sock)
        .arg("--vsock-port")
        .arg(VSOCK_PORT.to_string())
        .arg("--dns-socket")
        .arg(dns_server.socket_path())
        .arg("--dns-port")
        .arg(VSOCK_DNS_PORT.to_string())
        .arg("--http-proxy-port")
        .arg(http_proxy.port().to_string())
        .arg("--vcpus")
        .arg(args.vcpus.to_string())
        .arg("--ram-mib")
        .arg(args.ram_mib.to_string())
        .arg("--interactive")
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    apply_sanitized_worker_env(&mut cmd, true);

    let status = cmd.status();

    // Always clean up DNS/proxy bridges and ephemeral rootfs when the interactive shell exits.
    dns_server.stop();
    http_proxy.stop();
    let _ = fs::remove_file(&dummy_sock);
    let _ = fs::remove_dir_all(&ephemeral_rootfs);

    println!();
    match status {
        Ok(s) if s.success() => {
            ui::print_check_pass("MicroVM Destroyed", "ephemeral rootfs cleaned up");
            println!();
            Ok(())
        }
        Ok(s) => {
            let code = s.code().unwrap_or(1);
            ui::print_check_warn(
                "MicroVM Exited",
                &format!("status code {} (ephemeral rootfs cleaned up)", code),
            );
            println!();
            Ok(())
        }
        Err(e) => bail!("failed to launch interactive microVM worker: {}", e),
    }
}
