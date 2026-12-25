//! Shared wire protocol, security policies, exclusion filters, and framing for `krunbox`.

pub mod exclude;
pub mod framing;
pub mod messages;

/// Default `AF_VSOCK` port on which `krunbox-guest` listens inside the microVM.
pub const VSOCK_PORT: u32 = 5000;

/// Host-side `AF_VSOCK` port used by the guest's `127.0.0.1:53` DNS forwarder.
pub const VSOCK_DNS_PORT: u32 = 5001;

/// Default vCPU count allocated to the microVM.
pub const DEFAULT_VCPU_COUNT: u8 = 2;

/// Default RAM (in MiB) allocated to the microVM.
pub const DEFAULT_RAM_MIB: u32 = 1024;

/// Default wall-clock command execution timeout in seconds.
pub const DEFAULT_EXEC_TIMEOUT_SECS: u64 = 60;

/// Hard upper bound for wall-clock command execution timeout in seconds.
pub const MAX_EXEC_TIMEOUT_SECS: u64 = 300;

/// Default maximum bytes returned by `sandbox_read_file`.
pub const DEFAULT_READ_MAX_BYTES: usize = 65_536;

/// Hard upper bound for bytes returned by `sandbox_read_file`.
pub const MAX_READ_MAX_BYTES: usize = 4 * 1024 * 1024;

/// Hard upper bound for a single framed JSON wire message (16 MiB).
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Hard upper bound for a raw `SyncIn` tar payload stream (256 MiB).
pub const MAX_SYNC_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum captured stdout/stderr bytes per command execution (4 MiB).
pub const MAX_EXEC_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

/// Path to the guest daemon binary inside the Alpine microVM rootfs.
pub const GUEST_ENTRYPOINT: &str = "/sbin/krunbox-guest";

/// Working directory inside the microVM where host project files are synced.
pub const GUEST_WORKSPACE: &str = "/workspace";

/// Private / link-local CIDR blocks denied by the network isolation policy.
pub const BLOCKED_LAN_CIDRS: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
];

/// Host environment variable exact names that MUST never enter the microVM.
pub const FORBIDDEN_ENV_KEYS: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "OPENAI_API_KEY",
    "GOOGLE_API_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
];

/// Host environment variable prefixes that MUST never enter the microVM.
pub const FORBIDDEN_ENV_PREFIXES: &[&str] = &["AWS_", "AZURE_", "GCP_", "GOOGLE_CLOUD_"];

/// Returns `true` if the given environment variable name is forbidden inside the microVM.
pub fn is_forbidden_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    FORBIDDEN_ENV_KEYS.contains(&upper.as_str())
        || FORBIDDEN_ENV_PREFIXES
            .iter()
            .any(|prefix| upper.starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_bounds_are_ordered() {
        const {
            assert!(DEFAULT_EXEC_TIMEOUT_SECS <= MAX_EXEC_TIMEOUT_SECS);
            assert!(DEFAULT_READ_MAX_BYTES <= MAX_READ_MAX_BYTES);
        }
    }

    #[test]
    fn lan_blocklist_covers_rfc1918_and_link_local() {
        assert!(BLOCKED_LAN_CIDRS.contains(&"10.0.0.0/8"));
        assert!(BLOCKED_LAN_CIDRS.contains(&"172.16.0.0/12"));
        assert!(BLOCKED_LAN_CIDRS.contains(&"192.168.0.0/16"));
        assert!(BLOCKED_LAN_CIDRS.contains(&"169.254.0.0/16"));
    }

    #[test]
    fn forbidden_env_keys_detected() {
        assert!(is_forbidden_env_key("ANTHROPIC_API_KEY"));
        assert!(is_forbidden_env_key("gemini_api_key"));
        assert!(is_forbidden_env_key("AWS_SECRET_ACCESS_KEY"));
        assert!(is_forbidden_env_key("AWS_SESSION_TOKEN"));
        assert!(!is_forbidden_env_key("PATH"));
        assert!(!is_forbidden_env_key("HOME"));
    }
}
