use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use krunbox_proto::{DEFAULT_RAM_MIB, DEFAULT_VCPU_COUNT, VSOCK_PORT};

/// Cross-platform microVM MCP sandbox CLI powered by libkrun.
#[derive(Debug, Parser)]
#[command(
    name = "krunbox",
    version,
    about = "Hardware-isolated Linux microVM sandbox & MCP server for AI coding agents",
    long_about = None,
    propagate_version = true
)]
pub struct Cli {
    /// Enable verbose diagnostic logging (always routed to stderr).
    #[arg(short, long, global = true)]
    pub verbose: bool,

    /// Suppress the Figlet ASCII banner on interactive commands.
    #[arg(long, global = true)]
    pub no_banner: bool,

    /// Override the krunbox data directory (default: ~/.local/share/krunbox).
    #[arg(long, global = true, env = "KRUNBOX_HOME", value_name = "DIR")]
    pub data_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Check hypervisor support, libkrun/libkrunfw availability, and rootfs readiness.
    Doctor,

    /// Download and prepare the Alpine Linux microVM rootfs and inject krunbox-guest.
    Init(InitArgs),

    /// Start the MCP JSON-RPC 2.0 server over stdio (stdout stays 100% pure JSON-RPC).
    Mcp(McpArgs),

    /// Watch live LLM sandbox commands, output, file reads, and diffs in real time.
    Watch(WatchArgs),

    /// Open the read-only live security & strawberry toolbox dashboard (spawned automatically by `watch`).
    Dashboard(DashboardArgs),

    /// Launch an interactive isolated Linux microVM shell ("terminal computer").
    Shell(ShellArgs),

    /// Review a colorized diff of sandbox changes and apply to the host repo after confirmation.
    Apply(ApplyArgs),

    /// Manage persistent microVM OS snapshots (`list`, `delete`).
    Snapshot(SnapshotArgs),

    /// Internal microVM worker subprocess invoked by krunbox (calls krun_start_enter).
    #[command(name = "_vm-worker", hide = true)]
    VmWorker(VmWorkerArgs),
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// Alpine Linux minirootfs version to download.
    #[arg(long, default_value = "3.25.1")]
    pub alpine_version: String,

    /// Target guest architecture (x86_64 or aarch64). Defaults to host architecture.
    #[arg(long)]
    pub arch: Option<String>,

    /// Explicit path to a statically-linked krunbox-guest binary to inject into /sbin/krunbox-guest.
    #[arg(long, env = "KRUNBOX_GUEST_BIN", value_name = "PATH")]
    pub guest_bin: Option<PathBuf>,

    /// Only extract the Alpine minirootfs without installing git, bash, curl, python3, and nodejs.
    #[arg(long)]
    pub minimal: bool,

    /// Rebuild the rootfs even if an existing installation is present.
    #[arg(short, long)]
    pub force: bool,
}

#[derive(Debug, Args, Clone)]
pub struct McpArgs {
    /// Number of vCPUs allocated to the microVM.
    #[arg(long, default_value_t = DEFAULT_VCPU_COUNT)]
    pub vcpus: u8,

    /// RAM in MiB allocated to the microVM.
    #[arg(long, default_value_t = DEFAULT_RAM_MIB)]
    pub ram_mib: u32,

    /// Automatically open a separate terminal window running `krunbox watch` to observe LLM actions live.
    #[arg(long, env = "KRUNBOX_OPEN_TERMINAL")]
    pub open_terminal: bool,

    /// Optional saved OS snapshot name to boot from instead of the clean base Alpine rootfs.
    #[arg(long, value_name = "NAME")]
    pub snapshot: Option<String>,
}

#[derive(Debug, Args, Clone)]
pub struct WatchArgs {
    /// Skip prior events in the current session and only display newly arriving events.
    #[arg(long)]
    pub tail_only: bool,

    /// Exit automatically once the currently active MCP session ends (useful for scripting/tests).
    #[arg(long)]
    pub exit_on_end: bool,

    /// Do not automatically spawn the separate read-only `krunbox dashboard` sub-terminal.
    #[arg(long)]
    pub no_dashboard: bool,
}

#[derive(Debug, Args, Clone)]
pub struct DashboardArgs {
    /// Render one snapshot frame and exit (useful for testing/scripting).
    #[arg(long)]
    pub once: bool,
}

#[derive(Debug, Args, Clone)]
pub struct ShellArgs {
    /// Number of vCPUs allocated to the microVM.
    #[arg(long, default_value_t = DEFAULT_VCPU_COUNT)]
    pub vcpus: u8,

    /// RAM in MiB allocated to the microVM.
    #[arg(long, default_value_t = DEFAULT_RAM_MIB)]
    pub ram_mib: u32,

    /// Run a single command inside the microVM over the vsock guest agent and exit.
    #[arg(short = 'c', long = "exec", value_name = "CMD")]
    pub exec: Option<String>,

    /// Timeout in seconds when using `--exec`.
    #[arg(long, default_value_t = krunbox_proto::DEFAULT_EXEC_TIMEOUT_SECS)]
    pub timeout_secs: u64,

    /// Sync the current host directory into /workspace via airlock tar before starting.
    #[arg(long)]
    pub sync: bool,

    /// Boot from a saved OS snapshot instead of the clean base Alpine rootfs.
    #[arg(long, value_name = "NAME")]
    pub snapshot: Option<String>,
}

#[derive(Debug, Args)]
pub struct SnapshotArgs {
    #[command(subcommand)]
    pub action: SnapshotSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum SnapshotSubcommand {
    /// List all saved persistent microVM OS snapshots.
    List,
    /// Delete a saved OS snapshot by name.
    Delete { name: String },
}

#[derive(Debug, Args)]
pub struct ApplyArgs {
    /// Optional explicit path to a unified diff patch file (defaults to latest sandbox patch).
    #[arg(long, value_name = "PATH")]
    pub patch: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct VmWorkerArgs {
    /// Path to the ephemeral rootfs directory for this microVM session.
    #[arg(long)]
    pub rootfs: PathBuf,

    /// Host UNIX domain socket path mapped to guest AF_VSOCK.
    #[arg(long)]
    pub vsock_socket: PathBuf,

    /// Guest AF_VSOCK port to expose.
    #[arg(long, default_value_t = VSOCK_PORT)]
    pub vsock_port: u32,

    /// Number of vCPUs.
    #[arg(long, default_value_t = DEFAULT_VCPU_COUNT)]
    pub vcpus: u8,

    /// RAM in MiB.
    #[arg(long, default_value_t = DEFAULT_RAM_MIB)]
    pub ram_mib: u32,

    /// Launch an interactive shell instead of the guest RPC daemon.
    #[arg(long)]
    pub interactive: bool,

    /// Optional host file path to redirect microVM console output (prevents stdout pollution).
    #[arg(long)]
    pub console_log: Option<PathBuf>,

    /// Optional host UNIX socket path serving the guest-to-host vsock DNS bridge.
    #[arg(long)]
    pub dns_socket: Option<PathBuf>,

    /// Guest AF_VSOCK port for DNS forwarding.
    #[arg(long, default_value_t = krunbox_proto::VSOCK_DNS_PORT)]
    pub dns_port: u32,

    /// Optional host loopback HTTP/HTTPS CONNECT proxy port for universal DNS + LAN isolation.
    #[arg(long)]
    pub http_proxy_port: Option<u16>,
}
