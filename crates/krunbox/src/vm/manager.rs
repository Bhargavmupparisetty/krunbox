use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use krunbox_proto::{VSOCK_DNS_PORT, VSOCK_PORT};

use crate::config::KrunboxPaths;
use crate::vm::client::GuestClient;
use crate::vm::dns::{HostDnsServer, HostHttpProxy};
use crate::vm::krun_ffi::extra_library_search_dirs;

static SESSION_SEQ: AtomicU64 = AtomicU64::new(1);

/// Managed background `krunbox _vm-worker` microVM session with an ephemeral rootfs
/// and host-side `virtio-vsock` UNIX domain socket bridge.
pub struct VmSession {
    pub session_id: String,
    pub rootfs_dir: PathBuf,
    pub vsock_socket: PathBuf,
    pub console_log: PathBuf,
    dns_server: Option<HostDnsServer>,
    http_proxy: Option<HostHttpProxy>,
    child: Option<Child>,
}

impl VmSession {
    /// Prepare an ephemeral copy of the Alpine rootfs (or a named OS snapshot), spawn
    /// `krunbox _vm-worker`, and wait until `krunbox-guest` responds to `Ping` over `vsock`.
    pub async fn spawn(
        paths: &KrunboxPaths,
        vcpus: u8,
        ram_mib: u32,
        verbose: bool,
    ) -> Result<Self> {
        Self::spawn_from_rootfs(paths, &paths.rootfs_dir(), vcpus, ram_mib, verbose).await
    }

    pub async fn spawn_from_rootfs(
        paths: &KrunboxPaths,
        base_rootfs: &Path,
        vcpus: u8,
        ram_mib: u32,
        verbose: bool,
    ) -> Result<Self> {
        if !base_rootfs.is_dir() {
            bail!(
                "Alpine rootfs not initialized at {}. Run `krunbox init` first.",
                base_rootfs.display()
            );
        }
        let guest_bin = base_rootfs.join("sbin").join("krunbox-guest");
        if !guest_bin.is_file() {
            bail!(
                "krunbox-guest binary missing from {}. Build krunbox-guest and run `krunbox init --force`.",
                guest_bin.display()
            );
        }

        let session_id = next_session_id();
        let tmp = std::env::temp_dir();
        let runs_dir = paths.data_dir.join("runs");
        let _ = fs::create_dir_all(&runs_dir);
        let rootfs_dir = runs_dir.join(format!("krunbox-rootfs-{}", session_id));
        let vsock_socket = tmp.join(format!("krunbox-{}.sock", session_id));
        let dns_socket = tmp.join(format!("krunbox-{}-dns.sock", session_id));
        let console_log = tmp.join(format!("krunbox-{}.console.log", session_id));

        clone_ephemeral_rootfs(base_rootfs, &rootfs_dir)?;
        let dns_server = HostDnsServer::start(dns_socket.clone())?;
        let http_proxy = HostHttpProxy::start().await?;

        let exe = std::env::current_exe().context("failed to locate current krunbox executable")?;
        let mut cmd = Command::new(&exe);
        if verbose {
            cmd.arg("--verbose");
        }
        cmd.arg("_vm-worker")
            .arg("--rootfs")
            .arg(&rootfs_dir)
            .arg("--vsock-socket")
            .arg(&vsock_socket)
            .arg("--vsock-port")
            .arg(VSOCK_PORT.to_string())
            .arg("--dns-socket")
            .arg(dns_server.socket_path())
            .arg("--dns-port")
            .arg(VSOCK_DNS_PORT.to_string())
            .arg("--http-proxy-port")
            .arg(http_proxy.port().to_string())
            .arg("--vcpus")
            .arg(vcpus.to_string())
            .arg("--ram-mib")
            .arg(ram_mib.to_string())
            .arg("--console-log")
            .arg(&console_log)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(if verbose {
                Stdio::inherit()
            } else {
                Stdio::piped()
            });

        // Security Rule #3: clear host environment before spawning worker so host secrets
        // (ANTHROPIC_API_KEY, GEMINI_API_KEY, AWS_*, etc.) never enter the worker process.
        apply_sanitized_worker_env(&mut cmd, false);

        let child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn `_vm-worker` ({})", exe.display()))?;

        let mut session = Self {
            session_id,
            rootfs_dir,
            vsock_socket,
            console_log,
            dns_server: Some(dns_server),
            http_proxy: Some(http_proxy),
            child: Some(child),
        };

        if let Err(e) = session.wait_for_guest_ready(Duration::from_secs(15)).await {
            session.shutdown();
            return Err(e);
        }

        Ok(session)
    }

    async fn wait_for_guest_ready(&mut self, timeout: Duration) -> Result<()> {
        let start = Instant::now();
        let mut last_err = String::new();

        while start.elapsed() < timeout {
            // Fail fast if `_vm-worker` exited prematurely.
            if let Some(child) = self.child.as_mut() {
                if let Some(status) = child.try_wait()? {
                    let stderr_text = child
                        .stderr
                        .take()
                        .and_then(|mut s| {
                            let mut buf = String::new();
                            std::io::Read::read_to_string(&mut s, &mut buf).ok()?;
                            Some(buf)
                        })
                        .unwrap_or_default();
                    let console_text = fs::read_to_string(&self.console_log).unwrap_or_default();
                    bail!(
                        "microVM worker exited prematurely ({}). stderr: {} console: {}",
                        status,
                        stderr_text.trim(),
                        console_text.trim()
                    );
                }
            }

            if self.vsock_socket.exists() {
                match GuestClient::connect(&self.vsock_socket).await {
                    Ok(mut client) => match tokio::time::timeout(
                        Duration::from_millis(500),
                        client.ping(),
                    )
                    .await
                    {
                        Ok(Ok(_)) => return Ok(()),
                        Ok(Err(e)) => last_err = e.to_string(),
                        Err(_) => last_err = "ping timed out".to_string(),
                    },
                    Err(e) => last_err = e.to_string(),
                }
            }

            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let console_text = fs::read_to_string(&self.console_log).unwrap_or_default();
        bail!(
            "timed out waiting for krunbox-guest over vsock ({}): last_err='{}', console='{}'",
            self.vsock_socket.display(),
            last_err,
            console_text.trim()
        )
    }

    /// Open a fresh RPC client connection to `krunbox-guest` over the host vsock UNIX socket.
    pub async fn connect(&self) -> Result<GuestClient> {
        GuestClient::connect(&self.vsock_socket).await
    }

    /// Cleanly terminate the `_vm-worker` process and remove the ephemeral rootfs & sockets.
    pub fn shutdown(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(mut dns) = self.dns_server.take() {
            dns.stop();
        }
        if let Some(mut proxy) = self.http_proxy.take() {
            proxy.stop();
        }
        let _ = fs::remove_file(&self.vsock_socket);
        let _ = fs::remove_file(&self.console_log);
        let _ = fs::remove_dir_all(&self.rootfs_dir);
    }
}

impl Drop for VmSession {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub fn next_session_id() -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let seq = SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{}-{}-{}", std::process::id(), ts, seq)
}

/// Create an ephemeral copy (copy-on-write via reflink where supported) of the base Alpine rootfs.
pub fn clone_ephemeral_rootfs(src: &Path, dst: &Path) -> Result<()> {
    if dst.exists() {
        fs::remove_dir_all(dst)?;
    }

    #[cfg(target_os = "linux")]
    {
        let status = Command::new("cp")
            .args(["-a", "--reflink=auto"])
            .arg(src)
            .arg(dst)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if matches!(status, Ok(s) if s.success()) {
            let _ = sync_guest_resolv_conf(dst);
            return Ok(());
        }
    }

    #[cfg(target_os = "macos")]
    {
        let status = Command::new("cp")
            .args(["-cR"])
            .arg(src)
            .arg(dst)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if matches!(status, Ok(s) if s.success()) {
            let _ = sync_guest_resolv_conf(dst);
            return Ok(());
        }
    }

    copy_dir_recursive(src, dst)?;
    let _ = sync_guest_resolv_conf(dst);
    Ok(())
}

/// Populate the ephemeral rootfs `/etc/resolv.conf` with non-private upstream DNS servers
/// discovered from the host (handling systemd-resolved and ISP networks that block 1.1.1.1:53),
/// while filtering out loopback and RFC1918/link-local addresses.
fn sync_guest_resolv_conf(rootfs: &Path) -> Result<()> {
    let mut servers = Vec::new();
    for candidate in ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"] {
        if let Ok(text) = fs::read_to_string(candidate) {
            for ip in extract_public_nameservers(&text) {
                if !servers.contains(&ip) {
                    servers.push(ip);
                }
            }
            if !servers.is_empty() {
                break;
            }
        }
    }
    for fallback in ["1.1.1.1", "8.8.8.8"] {
        let s = fallback.to_string();
        if !servers.contains(&s) {
            servers.push(s);
        }
    }

    let etc_dir = rootfs.join("etc");
    fs::create_dir_all(&etc_dir)?;
    let body: String = servers
        .iter()
        .take(3)
        .map(|ns| format!("nameserver {}\n", ns))
        .collect();
    fs::write(etc_dir.join("resolv.conf"), body)?;
    Ok(())
}

fn extract_public_nameservers(resolv_conf: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in resolv_conf.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("nameserver") {
            if let Some(ip_str) = rest.split_whitespace().next() {
                if let Ok(ip) = ip_str.parse::<std::net::IpAddr>() {
                    if is_allowed_public_dns(ip) {
                        out.push(ip.to_string());
                    }
                }
            }
        }
    }
    out
}

fn is_allowed_public_dns(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            let is_private_or_local = v4.is_loopback()
                || v4.is_unspecified()
                || a == 10
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || (a == 169 && b == 254);
            !is_private_or_local
        }
        std::net::IpAddr::V6(v6) => {
            !v6.is_loopback() && !v6.is_unspecified() && !v6.is_unicast_link_local()
        }
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&from)?;
        let ft = meta.file_type();
        if ft.is_dir() {
            copy_dir_recursive(&from, &to)?;
        } else if ft.is_symlink() {
            let target = fs::read_link(&from)?;
            #[cfg(unix)]
            std::os::unix::fs::symlink(target, &to)?;
        } else if ft.is_file() {
            fs::copy(&from, &to)?;
        }
        #[cfg(unix)]
        if !ft.is_symlink() {
            let _ = fs::set_permissions(&to, meta.permissions());
        }
    }
    Ok(())
}

/// Clear all host environment variables on `_vm-worker` and pass ONLY safe dynamic-loader
/// and terminal variables so host API keys/credentials cannot leak into the worker or microVM.
pub fn apply_sanitized_worker_env(cmd: &mut Command, interactive: bool) {
    cmd.env_clear();

    if let Ok(path) = std::env::var("PATH") {
        cmd.env("PATH", path);
    }
    if let Ok(home) = std::env::var("HOME") {
        cmd.env("HOME", home);
    }
    if interactive {
        if let Ok(term) = std::env::var("TERM") {
            cmd.env("TERM", term);
        }
    }
    if let Ok(explicit) = std::env::var("KRUNBOX_LIBKRUN_PATH") {
        cmd.env("KRUNBOX_LIBKRUN_PATH", explicit);
    }

    // Prepend `~/.local/lib` and `/usr/local/lib` to LD_LIBRARY_PATH / DYLD_LIBRARY_PATH
    // so `libkrun`'s internal `dlopen("libkrunfw.so.5")` finds user-local installs automatically.
    let mut lib_paths: Vec<PathBuf> = extra_library_search_dirs()
        .into_iter()
        .filter(|d| d.is_dir())
        .collect();

    #[cfg(target_os = "linux")]
    let env_key = "LD_LIBRARY_PATH";
    #[cfg(target_os = "macos")]
    let env_key = "DYLD_LIBRARY_PATH";
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let env_key = "LD_LIBRARY_PATH";

    if let Ok(existing) = std::env::var(env_key) {
        for p in std::env::split_paths(&existing) {
            if !p.as_os_str().is_empty() && !lib_paths.contains(&p) {
                lib_paths.push(p);
            }
        }
    }

    if let Ok(joined) = std::env::join_paths(&lib_paths) {
        cmd.env(env_key, joined);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_nameserver_extraction_blocks_loopback_and_rfc1918() {
        let sample = "\
nameserver 127.0.0.53
nameserver 10.0.0.1
nameserver 172.16.5.1
nameserver 192.168.1.1
nameserver 169.254.169.254
nameserver 110.235.231.82
nameserver 144.48.72.82
";
        assert_eq!(
            extract_public_nameservers(sample),
            vec!["110.235.231.82", "144.48.72.82"]
        );
    }
}
