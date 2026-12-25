use std::fs;
use std::path::Path;

use anyhow::{bail, Context, Result};
use krunbox_proto::{is_forbidden_env_key, GUEST_ENTRYPOINT, GUEST_WORKSPACE};

use crate::cli::VmWorkerArgs;
use crate::vm::krun_ffi::{KrunLib, KRUN_LOG_LEVEL_INFO, KRUN_LOG_LEVEL_OFF};

/// Execute the `krunbox _vm-worker` subprocess.
///
/// Configures `libkrun` and invokes `krun_start_enter()`, which takes over this process
/// and never returns on success.
pub fn run_worker(args: &VmWorkerArgs, verbose: bool) -> Result<()> {
    if !args.rootfs.is_dir() {
        bail!(
            "ephemeral rootfs directory does not exist: {}",
            args.rootfs.display()
        );
    }

    let krun = KrunLib::load()?;
    if verbose {
        eprintln!(
            "[krunbox _vm-worker] loaded libkrun from {}",
            krun.loaded_from()
        );
    }

    let log_level = if verbose {
        KRUN_LOG_LEVEL_INFO
    } else {
        KRUN_LOG_LEVEL_OFF
    };
    let _ = krun.set_log_level(log_level);

    let ctx_id = krun.create_ctx()?;
    krun.set_vm_config(ctx_id, args.vcpus, args.ram_mib)?;
    krun.set_root(ctx_id, &args.rootfs)?;
    krun.set_workdir(ctx_id, GUEST_WORKSPACE)?;

    // Raise the worker process's own RLIMIT_NOFILE up to its hard limit (capped at 65536)
    // so libkrun's virtiofs daemon can handle large package installs like Chromium cleanly.
    #[cfg(unix)]
    raise_worker_nofile_limit();

    // Enforce guest rlimits against fork bombs while giving large toolchains/browsers
    // enough file descriptors: Linux RLIMIT_NPROC = 6, RLIMIT_NOFILE = 7.
    if let Err(e) = krun.set_rlimits(ctx_id, &["6=512:512", "7=16384:65536"]) {
        if verbose {
            eprintln!("[krunbox _vm-worker] warning: set_rlimits skipped ({})", e);
        }
    }

    // Wire up guest-to-host vsock DNS bridge (`listen = false`: host listens on `dns_socket`,
    // guest `127.0.0.1:53` forwarder connects to host `VSOCK_DNS_PORT`).
    if let Some(dns_sock) = &args.dns_socket {
        krun.add_vsock_port(ctx_id, args.dns_port, dns_sock, false)?;
    }

    // Build an explicit, secret-free guest environment (Security Rule #3).
    let guest_env = build_safe_guest_env(args.interactive, args.http_proxy_port);

    if args.interactive {
        let shell = select_guest_shell(&args.rootfs);
        if args.dns_socket.is_some() && args.rootfs.join("sbin/krunbox-guest").is_file() {
            let argv = vec![
                "--dns-port".to_string(),
                args.dns_port.to_string(),
                "--workspace".to_string(),
                GUEST_WORKSPACE.to_string(),
                "--shell".to_string(),
                shell.to_string(),
            ];
            if verbose {
                eprintln!(
                    "[krunbox _vm-worker] entering interactive microVM via guest DNS wrapper (shell={}, vcpus={}, ram={}MiB)",
                    shell, args.vcpus, args.ram_mib
                );
            }
            krun.set_exec(ctx_id, GUEST_ENTRYPOINT, &argv, &guest_env)?;
        } else {
            let argv = vec!["-l".to_string()];
            if verbose {
                eprintln!(
                    "[krunbox _vm-worker] entering interactive microVM (shell={}, vcpus={}, ram={}MiB)",
                    shell, args.vcpus, args.ram_mib
                );
            }
            krun.set_exec(ctx_id, shell, &argv, &guest_env)?;
        }
    } else {
        // Remove any stale UNIX socket before libkrun binds it.
        if args.vsock_socket.exists() {
            let _ = fs::remove_file(&args.vsock_socket);
        }
        if let Some(parent) = args.vsock_socket.parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!("failed to create vsock socket parent {}", parent.display())
            })?;
        }

        // Map guest AF_VSOCK port -> host UNIX socket with listen=true so the host initiates
        // connections directly to the guest agent listening on AF_VSOCK port 5000.
        krun.add_vsock_port(ctx_id, args.vsock_port, &args.vsock_socket, true)?;

        if let Some(console_log) = &args.console_log {
            if let Some(parent) = console_log.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Err(e) = krun.set_console_output(ctx_id, console_log) {
                if verbose {
                    eprintln!(
                        "[krunbox _vm-worker] warning: set_console_output skipped ({})",
                        e
                    );
                }
            }
        }

        let argv = vec![
            "--port".to_string(),
            args.vsock_port.to_string(),
            "--dns-port".to_string(),
            if args.dns_socket.is_some() {
                args.dns_port.to_string()
            } else {
                "0".to_string()
            },
            "--workspace".to_string(),
            GUEST_WORKSPACE.to_string(),
        ];

        if verbose {
            eprintln!(
                "[krunbox _vm-worker] entering daemon microVM (entry={}, vsock={} -> {}, vcpus={}, ram={}MiB)",
                GUEST_ENTRYPOINT,
                args.vsock_port,
                args.vsock_socket.display(),
                args.vcpus,
                args.ram_mib
            );
        }

        krun.set_exec(ctx_id, GUEST_ENTRYPOINT, &argv, &guest_env)?;
    }

    // Takes over this process on success.
    krun.start_enter(ctx_id)
}

fn select_guest_shell(rootfs: &Path) -> &'static str {
    if rootfs.join("bin/bash").exists() {
        "/bin/bash"
    } else {
        "/bin/sh"
    }
}

#[cfg(unix)]
fn raise_worker_nofile_limit() {
    unsafe {
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) == 0 {
            let desired = 65_536u64.min(lim.rlim_max);
            if lim.rlim_cur < desired {
                lim.rlim_cur = desired;
                let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &lim);
            }
        }
    }
}

/// Construct an explicit, sanitized guest environment.
///
/// Guarantees ZERO host secrets (`ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `AWS_*`, etc.)
/// ever enter the microVM.
pub fn build_safe_guest_env(interactive: bool, http_proxy_port: Option<u16>) -> Vec<String> {
    let term = if interactive {
        std::env::var("TERM")
            .ok()
            .filter(|v| !v.is_empty() && v.len() <= 64 && v.chars().all(|c| c.is_ascii_graphic()))
            .unwrap_or_else(|| "xterm-256color".to_string())
    } else {
        "dumb".to_string()
    };

    let mut entries = vec![
        (
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
        ),
        ("HOME", "/root".to_string()),
        ("TERM", term),
        ("LANG", "C.UTF-8".to_string()),
        ("GIT_TERMINAL_PROMPT", "0".to_string()),
        ("KRUNBOX_SANDBOX", "1".to_string()),
    ];

    if let Some(port) = http_proxy_port {
        let url = format!("http://127.0.0.1:{}", port);
        entries.push(("HTTP_PROXY", url.clone()));
        entries.push(("HTTPS_PROXY", url.clone()));
        entries.push(("http_proxy", url.clone()));
        entries.push(("https_proxy", url));
        entries.push(("NO_PROXY", "localhost,127.0.0.1".to_string()));
        entries.push(("no_proxy", "localhost,127.0.0.1".to_string()));
    }

    entries
        .into_iter()
        .filter(|(k, _)| !is_forbidden_env_key(k))
        .map(|(k, v)| format!("{}={}", k, v))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_guest_env_contains_zero_forbidden_keys() {
        let env = build_safe_guest_env(false, Some(8888));
        assert!(env.iter().any(|e| e.starts_with("PATH=")));
        assert!(env.iter().any(|e| e == "HOME=/root"));
        assert!(env.iter().any(|e| e == "HTTPS_PROXY=http://127.0.0.1:8888"));
        for entry in &env {
            let key = entry.split('=').next().unwrap_or("");
            assert!(!is_forbidden_env_key(key), "forbidden env leaked: {}", key);
        }
    }
}
