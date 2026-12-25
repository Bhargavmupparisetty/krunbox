use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use krunbox_proto::{DEFAULT_RAM_MIB, DEFAULT_VCPU_COUNT};
use serde::{Deserialize, Serialize};

/// Resolved filesystem paths used by `krunbox`.
#[derive(Debug, Clone)]
pub struct KrunboxPaths {
    pub data_dir: PathBuf,
}

impl KrunboxPaths {
    pub fn resolve(override_dir: Option<PathBuf>) -> Self {
        let data_dir = override_dir
            .or_else(|| dirs::data_local_dir().map(|d| d.join("krunbox")))
            .unwrap_or_else(|| PathBuf::from(".krunbox"));
        Self { data_dir }
    }

    pub fn rootfs_dir(&self) -> PathBuf {
        self.data_dir.join("rootfs")
    }

    pub fn cache_dir(&self) -> PathBuf {
        self.data_dir.join("cache")
    }

    pub fn state_dir(&self) -> PathBuf {
        self.data_dir.join("state")
    }

    pub fn rootfs_metadata_path(&self) -> PathBuf {
        self.rootfs_dir().join(".krunbox-rootfs.json")
    }

    pub fn guest_binary_in_rootfs(&self) -> PathBuf {
        self.rootfs_dir().join("sbin").join("krunbox-guest")
    }

    pub fn latest_patch_path(&self) -> PathBuf {
        self.state_dir().join("latest.patch")
    }

    pub fn live_events_path(&self) -> PathBuf {
        self.state_dir().join("events.jsonl")
    }

    pub fn watch_pid_path(&self) -> PathBuf {
        self.state_dir().join("watch.pid")
    }

    pub fn dashboard_pid_path(&self) -> PathBuf {
        self.state_dir().join("dashboard.pid")
    }

    pub fn dashboard_state_path(&self) -> PathBuf {
        self.state_dir().join("dashboard.json")
    }

    pub fn snapshots_dir(&self) -> PathBuf {
        self.data_dir.join("snapshots")
    }

    pub fn ensure_base_dirs(&self) -> Result<()> {
        fs::create_dir_all(&self.data_dir)
            .with_context(|| format!("failed to create data dir {}", self.data_dir.display()))?;
        fs::create_dir_all(self.cache_dir())
            .with_context(|| format!("failed to create cache dir {}", self.cache_dir().display()))?;
        fs::create_dir_all(self.state_dir())
            .with_context(|| format!("failed to create state dir {}", self.state_dir().display()))?;
        Ok(())
    }

    pub fn load_rootfs_metadata(&self) -> Option<RootfsMetadata> {
        let content = fs::read_to_string(self.rootfs_metadata_path()).ok()?;
        serde_json::from_str(&content).ok()
    }
}

/// Metadata written into `<rootfs>/.krunbox-rootfs.json` by `krunbox init`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootfsMetadata {
    pub alpine_version: String,
    pub arch: String,
    pub packages: Vec<String>,
    pub guest_injected: bool,
    pub guest_sha256: Option<String>,
    pub initialized_epoch_secs: u64,
}

/// Effective VM resource and isolation specification for status display.
#[derive(Debug, Clone)]
pub struct VmSpecSummary {
    pub vcpus: u8,
    pub ram_mib: u32,
    pub isolation_mode: &'static str,
    pub network_policy: &'static str,
}

impl Default for VmSpecSummary {
    fn default() -> Self {
        Self {
            vcpus: DEFAULT_VCPU_COUNT,
            ram_mib: DEFAULT_RAM_MIB,
            isolation_mode: "Hardware MicroVM (Airlock Sync Only)",
            network_policy: "Outbound NAT + RFC1918/Link-Local Blocked",
        }
    }
}

/// Return the default Alpine architecture name matching the current host.
pub fn host_alpine_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "aarch64",
        _ => "x86_64",
    }
}

/// Return the static musl Rust target triple for an Alpine architecture.
pub fn musl_target_for_arch(arch: &str) -> &'static str {
    match arch {
        "aarch64" => "aarch64-unknown-linux-musl",
        _ => "x86_64-unknown-linux-musl",
    }
}

/// Locate a compiled `krunbox-guest` binary if available locally.
pub fn discover_guest_binary(explicit: Option<&Path>, arch: &str) -> Option<PathBuf> {
    if let Some(p) = explicit {
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }

    let musl_target = musl_target_for_arch(arch);
    let mut candidates: Vec<PathBuf> = Vec::new();

    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            // Sibling binary in the same directory as krunbox
            candidates.push(exe_dir.join("krunbox-guest"));
            // Cargo target/<profile>/krunbox -> target/<musl-target>/{release,debug}/krunbox-guest
            if let Some(target_dir) = exe_dir.parent() {
                candidates.push(target_dir.join(musl_target).join("release").join("krunbox-guest"));
                candidates.push(target_dir.join(musl_target).join("debug").join("krunbox-guest"));
                candidates.push(target_dir.join("release").join("krunbox-guest"));
                candidates.push(target_dir.join("debug").join("krunbox-guest"));
            }
        }
    }

    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(
            cwd.join("target")
                .join(musl_target)
                .join("release")
                .join("krunbox-guest"),
        );
        candidates.push(
            cwd.join("target")
                .join(musl_target)
                .join("debug")
                .join("krunbox-guest"),
        );
        candidates.push(cwd.join("target").join("release").join("krunbox-guest"));
        candidates.push(cwd.join("target").join("debug").join("krunbox-guest"));
    }

    candidates.into_iter().find(|p| p.is_file())
}
