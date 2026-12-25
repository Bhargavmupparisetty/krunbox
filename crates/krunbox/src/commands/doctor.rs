use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;
use libloading::Library;
use owo_colors::OwoColorize;

use crate::config::{discover_guest_binary, host_alpine_arch, KrunboxPaths, VmSpecSummary};
use crate::ui::{self, StatusCard, Tone};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CheckState {
    Pass,
    Warn,
    Fail,
}

struct CheckResult {
    label: &'static str,
    state: CheckState,
    detail: String,
    hint: Option<String>,
}

pub fn run(paths: &KrunboxPaths, show_banner: bool) -> Result<()> {
    if show_banner {
        ui::print_banner();
    }

    let vm = VmSpecSummary::default();
    let meta = paths.load_rootfs_metadata();
    let rootfs_status = match &meta {
        Some(m) => format!(
            "Ready (Alpine {} / {}, {} pkgs)",
            m.alpine_version,
            m.arch,
            m.packages.len()
        ),
        None => "Not initialized (run `krunbox init`)".to_string(),
    };
    let rootfs_tone = if meta.is_some() {
        Tone::Good
    } else {
        Tone::Warn
    };

    StatusCard::new("Sandbox Configuration")
        .row(
            "vCPU / RAM",
            format!("{} vCPU  •  {} MiB", vm.vcpus, vm.ram_mib),
            Tone::Accent,
        )
        .row("Isolation Mode", vm.isolation_mode, Tone::Good)
        .row("Network Policy", vm.network_policy, Tone::Accent)
        .row("Rootfs Status", rootfs_status, rootfs_tone)
        .row("Data Directory", paths.data_dir.display().to_string(), Tone::Muted)
        .print();
    println!();

    ui::print_section("System Diagnostics");
    println!();

    let checks = vec![
        check_host_platform(),
        check_hypervisor(),
        check_libkrun(),
        check_libkrunfw(),
        check_rootfs(paths),
        check_guest_binary(paths),
    ];

    let mut pass_count = 0usize;
    let mut warn_count = 0usize;
    let mut fail_count = 0usize;

    for check in &checks {
        match check.state {
            CheckState::Pass => {
                pass_count += 1;
                ui::print_check_pass(check.label, &check.detail);
            }
            CheckState::Warn => {
                warn_count += 1;
                ui::print_check_warn(check.label, &check.detail);
            }
            CheckState::Fail => {
                fail_count += 1;
                ui::print_check_fail(check.label, &check.detail);
            }
        }
        if let Some(hint) = &check.hint {
            ui::print_hint(hint);
        }
    }

    println!();
    if fail_count == 0 && warn_count == 0 {
        println!(
            "  {} {}",
            "READY".black().on_bright_green().bold(),
            "All checks passed. Your system is ready to launch krunbox microVMs.".bright_green()
        );
    } else if fail_count == 0 {
        println!(
            "  {} {}",
            "PARTIAL".black().on_yellow().bold(),
            format!(
                "{} passed, {} warning(s). Address warnings above to complete setup.",
                pass_count, warn_count
            )
            .yellow()
        );
    } else {
        println!(
            "  {} {}",
            "ACTION REQUIRED".white().on_bright_red().bold(),
            format!(
                "{} passed, {} warning(s), {} failed. Resolve errors above before running VMs.",
                pass_count, warn_count, fail_count
            )
            .bright_red()
        );
    }
    println!();

    Ok(())
}

fn check_host_platform() -> CheckResult {
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    CheckResult {
        label: "Host Platform",
        state: CheckState::Pass,
        detail: format!("{} / {}", os, arch),
        hint: None,
    }
}

fn check_hypervisor() -> CheckResult {
    #[cfg(target_os = "linux")]
    {
        let kvm_path = Path::new("/dev/kvm");
        if !kvm_path.exists() {
            return CheckResult {
                label: "Hypervisor (KVM)",
                state: CheckState::Fail,
                detail: "/dev/kvm not found".to_string(),
                hint: Some(
                    "Enable virtualization (VT-x/AMD-V) in BIOS and load `kvm_intel` or `kvm_amd`."
                        .to_string(),
                ),
            };
        }
        match fs::OpenOptions::new().read(true).write(true).open(kvm_path) {
            Ok(_) => CheckResult {
                label: "Hypervisor (KVM)",
                state: CheckState::Pass,
                detail: "/dev/kvm accessible (read/write)".to_string(),
                hint: None,
            },
            Err(e) => CheckResult {
                label: "Hypervisor (KVM)",
                state: CheckState::Fail,
                detail: format!("/dev/kvm not accessible ({})", e),
                hint: Some("Add your user to the `kvm` group: sudo usermod -aG kvm $USER".to_string()),
            },
        }
    }

    #[cfg(target_os = "macos")]
    {
        let output = std::process::Command::new("sysctl")
            .args(["-n", "kern.hv_support"])
            .output();
        match output {
            Ok(out) if String::from_utf8_lossy(&out.stdout).trim() == "1" => CheckResult {
                label: "Hypervisor (HVF)",
                state: CheckState::Pass,
                detail: "Apple Hypervisor.framework available (kern.hv_support=1)".to_string(),
                hint: None,
            },
            _ => CheckResult {
                label: "Hypervisor (HVF)",
                state: CheckState::Fail,
                detail: "Hypervisor.framework not available".to_string(),
                hint: Some("Ensure macOS virtualization is supported on this hardware.".to_string()),
            },
        }
    }

    #[cfg(target_os = "windows")]
    {
        CheckResult {
            label: "Hypervisor (WHP)",
            state: CheckState::Warn,
            detail: "Windows Hypervisor Platform detected (runtime verification at boot)".to_string(),
            hint: Some("Enable 'Windows Hypervisor Platform' in Windows Optional Features.".to_string()),
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        CheckResult {
            label: "Hypervisor",
            state: CheckState::Fail,
            detail: format!("Unsupported OS: {}", std::env::consts::OS),
            hint: None,
        }
    }
}

fn candidate_library_paths(names: &[&str]) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for name in names {
        paths.push(PathBuf::from(name));
    }

    let mut search_dirs: Vec<PathBuf> = vec![
        PathBuf::from("/usr/local/lib"),
        PathBuf::from("/usr/local/lib64"),
        PathBuf::from("/usr/lib"),
        PathBuf::from("/usr/lib64"),
        PathBuf::from("/usr/lib/x86_64-linux-gnu"),
        PathBuf::from("/usr/lib/aarch64-linux-gnu"),
        PathBuf::from("/opt/homebrew/lib"),
    ];
    if let Some(home) = dirs::home_dir() {
        search_dirs.push(home.join(".local").join("lib"));
        search_dirs.push(home.join(".local").join("lib64"));
    }

    for dir in search_dirs {
        for name in names {
            let p = dir.join(name);
            if p.exists() {
                paths.push(p);
            }
        }
    }
    paths
}

fn probe_shared_library(names: &[&str], required_symbols: &[&[u8]]) -> Option<String> {
    for candidate in candidate_library_paths(names) {
        // SAFETY: We only load well-known system shared libraries (`libkrun` / `libkrunfw`)
        // to verify presence and exported symbol availability without calling them.
        if let Ok(lib) = unsafe { Library::new(&candidate) } {
            let all_present = required_symbols.iter().all(|sym| unsafe {
                lib.get::<*const ()>(sym).is_ok()
            });
            if all_present {
                return Some(candidate.display().to_string());
            }
        }
    }
    None
}

fn check_libkrun() -> CheckResult {
    #[cfg(target_os = "linux")]
    let names = &["libkrun.so.1", "libkrun.so"];
    #[cfg(target_os = "macos")]
    let names = &["libkrun.dylib", "libkrun.1.dylib"];
    #[cfg(target_os = "windows")]
    let names = &["krun.dll", "libkrun.dll"];
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    let names = &["libkrun.so"];

    let required: &[&[u8]] = &[b"krun_create_ctx\0", b"krun_start_enter\0"];
    if let Some(found) = probe_shared_library(names, required) {
        CheckResult {
            label: "libkrun Runtime",
            state: CheckState::Pass,
            detail: format!("loaded ({})", found),
            hint: None,
        }
    } else {
        #[cfg(target_os = "macos")]
        let hint = "Install via Homebrew: brew tap slp/krun && brew install libkrun";
        #[cfg(target_os = "linux")]
        let hint = "Install libkrun (e.g. build from https://github.com/containers/libkrun or install distro package) into /usr/local/lib or ~/.local/lib.";
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let hint = "Install libkrun shared library into your system library search path.";

        CheckResult {
            label: "libkrun Runtime",
            state: CheckState::Fail,
            detail: "libkrun shared library not found".to_string(),
            hint: Some(hint.to_string()),
        }
    }
}

fn check_libkrunfw() -> CheckResult {
    #[cfg(target_os = "linux")]
    let names = &[
        "libkrunfw.so.5",
        "libkrunfw.so.4",
        "libkrunfw.so.3",
        "libkrunfw.so.6",
        "libkrunfw.so",
    ];
    #[cfg(target_os = "macos")]
    let names = &[
        "libkrunfw.5.dylib",
        "libkrunfw.4.dylib",
        "libkrunfw.3.dylib",
        "libkrunfw.dylib",
    ];
    #[cfg(target_os = "windows")]
    let names = &["krunfw.dll", "libkrunfw.dll"];
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    let names = &["libkrunfw.so"];

    if let Some(found) = probe_shared_library(names, &[]) {
        CheckResult {
            label: "libkrunfw Kernel",
            state: CheckState::Pass,
            detail: format!("loaded ({})", found),
            hint: None,
        }
    } else {
        CheckResult {
            label: "libkrunfw Kernel",
            state: CheckState::Warn,
            detail: "libkrunfw shared library not found".to_string(),
            hint: Some(
                "libkrun requires libkrunfw (prebuilt Linux kernel payload) at VM boot time."
                    .to_string(),
            ),
        }
    }
}

fn check_rootfs(paths: &KrunboxPaths) -> CheckResult {
    let rootfs = paths.rootfs_dir();
    if !rootfs.is_dir() {
        return CheckResult {
            label: "Alpine Rootfs",
            state: CheckState::Warn,
            detail: format!("not initialized ({})", rootfs.display()),
            hint: Some("Run `krunbox init` to download and prepare the Alpine microVM rootfs.".to_string()),
        };
    }

    let tools = [
        ("sh", "bin/sh"),
        ("git", "usr/bin/git"),
        ("bash", "bin/bash"),
        ("curl", "usr/bin/curl"),
        ("python3", "usr/bin/python3"),
        ("node", "usr/bin/node"),
    ];

    let present: Vec<&str> = tools
        .iter()
        .filter(|(_, rel)| rootfs.join(rel).exists() || rootfs.join(rel).symlink_metadata().is_ok())
        .map(|(name, _)| *name)
        .collect();

    if present.contains(&"sh") {
        let version = paths
            .load_rootfs_metadata()
            .map(|m| format!("Alpine {} ({})", m.alpine_version, m.arch))
            .unwrap_or_else(|| "Alpine rootfs".to_string());
        CheckResult {
            label: "Alpine Rootfs",
            state: CheckState::Pass,
            detail: format!("{} — tools: {}", version, present.join(", ")),
            hint: None,
        }
    } else {
        CheckResult {
            label: "Alpine Rootfs",
            state: CheckState::Fail,
            detail: "rootfs directory exists but /bin/sh is missing".to_string(),
            hint: Some("Run `krunbox init --force` to rebuild the rootfs.".to_string()),
        }
    }
}

fn check_guest_binary(paths: &KrunboxPaths) -> CheckResult {
    let injected = paths.guest_binary_in_rootfs();
    if injected.is_file() {
        let static_info = inspect_elf_static(&injected);
        return CheckResult {
            label: "Guest Agent Binary",
            state: CheckState::Pass,
            detail: format!("injected at /sbin/krunbox-guest ({})", static_info),
            hint: None,
        };
    }

    let arch = host_alpine_arch();
    if let Some(local) = discover_guest_binary(None, arch) {
        CheckResult {
            label: "Guest Agent Binary",
            state: CheckState::Warn,
            detail: format!("built at {}, not yet injected into rootfs", local.display()),
            hint: Some("Run `krunbox init --force` to inject /sbin/krunbox-guest.".to_string()),
        }
    } else {
        CheckResult {
            label: "Guest Agent Binary",
            state: CheckState::Warn,
            detail: "krunbox-guest binary not found".to_string(),
            hint: Some(format!(
                "Build static guest: cargo build -p krunbox-guest --target {}-unknown-linux-musl --release",
                arch
            )),
        }
    }
}

/// Inspect the first bytes of a binary to check if it is a statically-linked ELF executable.
fn inspect_elf_static(path: &Path) -> &'static str {
    let Ok(bytes) = fs::read(path) else {
        return "unreadable";
    };
    if bytes.len() < 64 || &bytes[0..4] != b"\x7fELF" {
        return "non-ELF";
    }
    // ELF64 header check for PT_INTERP (type = 3) in program headers.
    let is_64 = bytes[4] == 2;
    let is_le = bytes[5] == 1;
    if !is_64 || !is_le {
        return "ELF";
    }
    let e_phoff = u64::from_le_bytes(bytes[32..40].try_into().unwrap_or([0; 8])) as usize;
    let e_phentsize = u16::from_le_bytes(bytes[54..56].try_into().unwrap_or([0; 2])) as usize;
    let e_phnum = u16::from_le_bytes(bytes[56..58].try_into().unwrap_or([0; 2])) as usize;

    let mut has_interp = false;
    for i in 0..e_phnum {
        let off = e_phoff.saturating_add(i.saturating_mul(e_phentsize));
        if off + 4 <= bytes.len() {
            let p_type = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap_or([0; 4]));
            if p_type == 3 {
                // PT_INTERP -> dynamically linked
                has_interp = true;
                break;
            }
        }
    }

    if has_interp {
        "ELF64 dynamic"
    } else {
        "ELF64 static"
    }
}
