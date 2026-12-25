//! `krunbox-guest` — Lightweight static guest agent daemon running inside the microVM.
//!
//! Listens on `AF_VSOCK` port 5000 (or `--unix-socket <PATH>` for local testing) and speaks
//! a 4-byte length-prefixed JSON protocol, while also serving a `127.0.0.1:53` UDP DNS
//! forwarder over `AF_VSOCK` port 5001 so `apk`, `pip`, `npm`, `curl`, `python3`, `node`,
//! and headless browsers resolve DNS reliably on every host network.

mod dns_proxy;
mod handler;
mod vsock;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::thread;

use krunbox_proto::{is_forbidden_env_key, GUEST_WORKSPACE, VSOCK_DNS_PORT, VSOCK_PORT};

struct GuestConfig {
    port: u32,
    dns_port: u32,
    workspace: PathBuf,
    unix_socket: Option<PathBuf>,
    interactive_shell: Option<String>,
}

fn parse_args() -> GuestConfig {
    let mut port = VSOCK_PORT;
    let mut dns_port = VSOCK_DNS_PORT;
    let mut workspace = PathBuf::from(GUEST_WORKSPACE);
    let mut unix_socket: Option<PathBuf> = None;
    let mut interactive_shell: Option<String> = None;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--version" | "-V" => {
                println!("krunbox-guest {}", env!("CARGO_PKG_VERSION"));
                process::exit(0);
            }
            "--port" => {
                if let Some(val) = args.next() {
                    if let Ok(p) = val.parse::<u32>() {
                        port = p;
                    }
                }
            }
            "--dns-port" => {
                if let Some(val) = args.next() {
                    if let Ok(p) = val.parse::<u32>() {
                        dns_port = p;
                    }
                }
            }
            "--workspace" => {
                if let Some(val) = args.next() {
                    workspace = PathBuf::from(val);
                }
            }
            "--unix-socket" => {
                if let Some(val) = args.next() {
                    unix_socket = Some(PathBuf::from(val));
                }
            }
            "--shell" => {
                if let Some(val) = args.next() {
                    interactive_shell = Some(val);
                }
            }
            _ => {}
        }
    }

    GuestConfig {
        port,
        dns_port,
        workspace,
        unix_socket,
        interactive_shell,
    }
}

fn sanitize_environment() {
    let to_remove: Vec<String> = env::vars()
        .map(|(k, _)| k)
        .filter(|k| is_forbidden_env_key(k))
        .collect();
    for key in to_remove {
        env::remove_var(key);
    }

    if env::var_os("PATH").is_none() {
        env::set_var(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        );
    }
    if env::var_os("HOME").is_none() {
        env::set_var("HOME", "/root");
    }
}

#[cfg(target_os = "linux")]
fn init_guest_mounts_if_pid1() {
    if unsafe { libc::getpid() } != 1 {
        return;
    }

    let mounts: &[(&str, &str, &str)] = &[
        ("proc", "/proc", "proc"),
        ("sysfs", "/sys", "sysfs"),
        ("tmpfs", "/tmp", "tmpfs"),
    ];
    for (source, target, fstype) in mounts {
        let _ = fs::create_dir_all(target);
        if let (Ok(s), Ok(t), Ok(f)) = (
            std::ffi::CString::new(*source),
            std::ffi::CString::new(*target),
            std::ffi::CString::new(*fstype),
        ) {
            unsafe {
                libc::mount(s.as_ptr(), t.as_ptr(), f.as_ptr(), 0, std::ptr::null());
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn init_guest_mounts_if_pid1() {}

fn serve_unix(sock_path: &Path, workspace: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::net::UnixListener;
        let _ = fs::remove_file(sock_path);
        let listener = UnixListener::bind(sock_path)?;
        eprintln!(
            "[krunbox-guest] listening on unix://{} (workspace={})",
            sock_path.display(),
            workspace.display()
        );
        for incoming in listener.incoming() {
            match incoming {
                Ok(mut stream) => {
                    let ws = workspace.to_path_buf();
                    thread::spawn(move || handler::handle_connection(&mut stream, &ws));
                }
                Err(e) => eprintln!("[krunbox-guest] accept error: {}", e),
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (sock_path, workspace);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "unix sockets not supported on this platform",
        ))
    }
}

#[cfg(target_os = "linux")]
fn serve_vsock(port: u32, workspace: &Path) -> std::io::Result<()> {
    let listener = vsock::VsockListener::bind(port)?;
    eprintln!(
        "[krunbox-guest] listening on vsock://ANY:{} (workspace={})",
        listener.port(),
        workspace.display()
    );
    loop {
        match listener.accept() {
            Ok(mut stream) => {
                let ws = workspace.to_path_buf();
                thread::spawn(move || handler::handle_connection(&mut stream, &ws));
            }
            Err(e) => {
                eprintln!("[krunbox-guest] vsock accept error: {}", e);
                thread::sleep(std::time::Duration::from_millis(50));
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn serve_vsock(_port: u32, _workspace: &Path) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "AF_VSOCK listener is only supported on Linux guests",
    ))
}

fn main() {
    let cfg = parse_args();
    sanitize_environment();
    init_guest_mounts_if_pid1();

    if let Err(e) = fs::create_dir_all(&cfg.workspace) {
        eprintln!(
            "[krunbox-guest] failed to create workspace {}: {}",
            cfg.workspace.display(),
            e
        );
        process::exit(1);
    }

    // Start local 127.0.0.1:53 -> host vsock DNS forwarder when running inside a microVM.
    if cfg.unix_socket.is_none() && cfg.dns_port > 0 {
        dns_proxy::spawn_dns_proxy(cfg.dns_port);
    }

    // Interactive shell mode (`krunbox shell`): keep the DNS proxy thread alive in this
    // parent process while running the interactive login shell as a child.
    if let Some(shell_bin) = &cfg.interactive_shell {
        let status = Command::new(shell_bin)
            .arg("-l")
            .current_dir(&cfg.workspace)
            .status();
        let code = status.ok().and_then(|s| s.code()).unwrap_or(1);
        process::exit(code);
    }

    let res = if let Some(sock_path) = &cfg.unix_socket {
        serve_unix(sock_path, &cfg.workspace)
    } else {
        serve_vsock(cfg.port, &cfg.workspace)
    };

    if let Err(e) = res {
        eprintln!("[krunbox-guest] fatal error: {}", e);
        process::exit(1);
    }
}
