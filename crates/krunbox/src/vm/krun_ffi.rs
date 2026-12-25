//! Dynamic FFI bindings to `libkrun` (v1 ABI: `krun_create_ctx`, `krun_start_enter`, etc.).
//!
//! Loading `libkrun` dynamically via `libloading` keeps `krunbox` portable and compilable
//! across Linux, macOS, and Windows even when `libkrun` is installed at runtime in
//! `/usr/local/lib`, `/opt/homebrew/lib`, or `~/.local/lib`.

use std::ffi::{c_char, CString};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use libloading::Library;

/// `libkrun` log levels (`KRUN_LOG_LEVEL_*`).
pub const KRUN_LOG_LEVEL_OFF: u32 = 0;
pub const KRUN_LOG_LEVEL_INFO: u32 = 3;

/// `virtio-net` compatibility features for `passt` (`COMPAT_NET_FEATURES`).
#[allow(dead_code)]
pub const COMPAT_NET_FEATURES: u32 =
    (1 << 0) | (1 << 1) | (1 << 7) | (1 << 10) | (1 << 11) | (1 << 14);

type KrunSetLogLevelFn = unsafe extern "C" fn(u32) -> i32;
type KrunCreateCtxFn = unsafe extern "C" fn() -> i32;
type KrunFreeCtxFn = unsafe extern "C" fn(u32) -> i32;
type KrunSetVmConfigFn = unsafe extern "C" fn(u32, u8, u32) -> i32;
type KrunSetRootFn = unsafe extern "C" fn(u32, *const c_char) -> i32;
type KrunSetWorkdirFn = unsafe extern "C" fn(u32, *const c_char) -> i32;
type KrunSetExecFn =
    unsafe extern "C" fn(u32, *const c_char, *const *const c_char, *const *const c_char) -> i32;
type KrunAddVsockPortFn = unsafe extern "C" fn(u32, u32, *const c_char) -> i32;
type KrunAddVsockPort2Fn = unsafe extern "C" fn(u32, u32, *const c_char, bool) -> i32;
type KrunSetConsoleOutputFn = unsafe extern "C" fn(u32, *const c_char) -> i32;
type KrunSetRlimitsFn = unsafe extern "C" fn(u32, *const *const c_char) -> i32;
type KrunAddNetUnixstreamFn =
    unsafe extern "C" fn(u32, *const c_char, i32, *const u8, u32, u32) -> i32;
type KrunStartEnterFn = unsafe extern "C" fn(u32) -> i32;

/// Loaded `libkrun` shared library handle.
pub struct KrunLib {
    lib: Library,
    loaded_from: String,
}

impl KrunLib {
    /// Locate and dynamically load `libkrun` from standard system or user-local library paths.
    pub fn load() -> Result<Self> {
        let candidates = candidate_libkrun_paths();
        let mut last_err = None;

        for path in candidates {
            // SAFETY: Loading the well-known `libkrun` shared library by standard path/SONAME.
            match unsafe { Library::new(&path) } {
                Ok(lib) => {
                    // Verify mandatory v1 ABI entrypoints exist.
                    let has_core = unsafe {
                        lib.get::<KrunCreateCtxFn>(b"krun_create_ctx\0").is_ok()
                            && lib.get::<KrunStartEnterFn>(b"krun_start_enter\0").is_ok()
                    };
                    if has_core {
                        return Ok(Self {
                            lib,
                            loaded_from: path.display().to_string(),
                        });
                    }
                }
                Err(e) => last_err = Some(e.to_string()),
            }
        }

        bail!(
            "failed to load libkrun shared library ({}). Run `krunbox doctor` for installation guidance.",
            last_err.unwrap_or_else(|| "not found in library search paths".to_string())
        )
    }

    pub fn loaded_from(&self) -> &str {
        &self.loaded_from
    }

    pub fn set_log_level(&self, level: u32) -> Result<()> {
        unsafe {
            let f: libloading::Symbol<KrunSetLogLevelFn> = self
                .lib
                .get(b"krun_set_log_level\0")
                .context("missing symbol krun_set_log_level")?;
            check_rc("krun_set_log_level", f(level))
        }
    }

    pub fn create_ctx(&self) -> Result<u32> {
        unsafe {
            let f: libloading::Symbol<KrunCreateCtxFn> = self
                .lib
                .get(b"krun_create_ctx\0")
                .context("missing symbol krun_create_ctx")?;
            let rc = f();
            if rc < 0 {
                bail!("krun_create_ctx failed with error code {}", rc);
            }
            Ok(rc as u32)
        }
    }

    #[allow(dead_code)]
    pub fn free_ctx(&self, ctx_id: u32) -> Result<()> {
        unsafe {
            let f: libloading::Symbol<KrunFreeCtxFn> = self
                .lib
                .get(b"krun_free_ctx\0")
                .context("missing symbol krun_free_ctx")?;
            check_rc("krun_free_ctx", f(ctx_id))
        }
    }

    pub fn set_vm_config(&self, ctx_id: u32, num_vcpus: u8, ram_mib: u32) -> Result<()> {
        unsafe {
            let f: libloading::Symbol<KrunSetVmConfigFn> = self
                .lib
                .get(b"krun_set_vm_config\0")
                .context("missing symbol krun_set_vm_config")?;
            check_rc("krun_set_vm_config", f(ctx_id, num_vcpus, ram_mib))
        }
    }

    pub fn set_root(&self, ctx_id: u32, root_path: &Path) -> Result<()> {
        let c_root = path_to_cstring(root_path)?;
        unsafe {
            let f: libloading::Symbol<KrunSetRootFn> = self
                .lib
                .get(b"krun_set_root\0")
                .context("missing symbol krun_set_root")?;
            check_rc("krun_set_root", f(ctx_id, c_root.as_ptr()))
        }
    }

    pub fn set_workdir(&self, ctx_id: u32, workdir: &str) -> Result<()> {
        let c_wd = CString::new(workdir).context("invalid workdir string")?;
        unsafe {
            let f: libloading::Symbol<KrunSetWorkdirFn> = self
                .lib
                .get(b"krun_set_workdir\0")
                .context("missing symbol krun_set_workdir")?;
            check_rc("krun_set_workdir", f(ctx_id, c_wd.as_ptr()))
        }
    }

    /// Configure guest entrypoint, argv, and an EXPLICIT environment list.
    ///
    /// Security rule: `envp` is NEVER passed as NULL so `libkrun` cannot inherit host secrets.
    pub fn set_exec(
        &self,
        ctx_id: u32,
        exec_path: &str,
        argv: &[String],
        envp: &[String],
    ) -> Result<()> {
        let c_exec = CString::new(exec_path).context("invalid exec_path")?;
        let c_argv: Vec<CString> = argv
            .iter()
            .map(|s| CString::new(s.as_str()).context("invalid argv string"))
            .collect::<Result<_>>()?;
        let mut argv_ptrs: Vec<*const c_char> = c_argv.iter().map(|s| s.as_ptr()).collect();
        argv_ptrs.push(std::ptr::null());

        let c_envp: Vec<CString> = envp
            .iter()
            .map(|s| CString::new(s.as_str()).context("invalid envp string"))
            .collect::<Result<_>>()?;
        let mut envp_ptrs: Vec<*const c_char> = c_envp.iter().map(|s| s.as_ptr()).collect();
        envp_ptrs.push(std::ptr::null());

        unsafe {
            let f: libloading::Symbol<KrunSetExecFn> = self
                .lib
                .get(b"krun_set_exec\0")
                .context("missing symbol krun_set_exec")?;
            check_rc(
                "krun_set_exec",
                f(ctx_id, c_exec.as_ptr(), argv_ptrs.as_ptr(), envp_ptrs.as_ptr()),
            )
        }
    }

    /// Map a guest `AF_VSOCK` port to a host UNIX domain socket path.
    ///
    /// When `listen` is `true`, `libkrun` listens on `socket_path` on the host and forwards
    /// incoming host connections to `port` inside the guest (`krun_add_vsock_port2`).
    pub fn add_vsock_port(
        &self,
        ctx_id: u32,
        port: u32,
        socket_path: &Path,
        listen: bool,
    ) -> Result<()> {
        let c_sock = path_to_cstring(socket_path)?;
        unsafe {
            if let Ok(f2) = self.lib.get::<KrunAddVsockPort2Fn>(b"krun_add_vsock_port2\0") {
                return check_rc(
                    "krun_add_vsock_port2",
                    f2(ctx_id, port, c_sock.as_ptr(), listen),
                );
            }
            if listen {
                bail!("loaded libkrun does not export `krun_add_vsock_port2` required for host-initiated vsock connections");
            }
            let f: libloading::Symbol<KrunAddVsockPortFn> = self
                .lib
                .get(b"krun_add_vsock_port\0")
                .context("missing symbol krun_add_vsock_port")?;
            check_rc("krun_add_vsock_port", f(ctx_id, port, c_sock.as_ptr()))
        }
    }

    /// Redirect microVM serial/console output to a host file (preventing stdout pollution).
    pub fn set_console_output(&self, ctx_id: u32, log_path: &Path) -> Result<()> {
        let c_path = path_to_cstring(log_path)?;
        unsafe {
            if let Ok(f) = self
                .lib
                .get::<KrunSetConsoleOutputFn>(b"krun_set_console_output\0")
            {
                return check_rc("krun_set_console_output", f(ctx_id, c_path.as_ptr()));
            }
        }
        Ok(())
    }

    /// Configure guest resource limits (`"RESOURCE=SOFT:HARD"`).
    pub fn set_rlimits(&self, ctx_id: u32, rlimits: &[&str]) -> Result<()> {
        let c_limits: Vec<CString> = rlimits
            .iter()
            .map(|s| CString::new(*s).context("invalid rlimit string"))
            .collect::<Result<_>>()?;
        let mut ptrs: Vec<*const c_char> = c_limits.iter().map(|s| s.as_ptr()).collect();
        ptrs.push(std::ptr::null());

        unsafe {
            if let Ok(f) = self.lib.get::<KrunSetRlimitsFn>(b"krun_set_rlimits\0") {
                return check_rc("krun_set_rlimits", f(ctx_id, ptrs.as_ptr()));
            }
        }
        Ok(())
    }

    /// Optional: attach a `virtio-net` unixstream backend (e.g., `passt`) for network isolation.
    #[allow(dead_code)]
    pub fn add_net_unixstream(
        &self,
        ctx_id: u32,
        socket_path: &Path,
        mac: [u8; 6],
        features: u32,
        flags: u32,
    ) -> Result<()> {
        let c_path = path_to_cstring(socket_path)?;
        unsafe {
            let f: libloading::Symbol<KrunAddNetUnixstreamFn> = self
                .lib
                .get(b"krun_add_net_unixstream\0")
                .context("missing symbol krun_add_net_unixstream")?;
            check_rc(
                "krun_add_net_unixstream",
                f(ctx_id, c_path.as_ptr(), -1, mac.as_ptr(), features, flags),
            )
        }
    }

    /// Enter the microVM. On success this takes over the calling process and never returns.
    pub fn start_enter(&self, ctx_id: u32) -> Result<()> {
        unsafe {
            let f: libloading::Symbol<KrunStartEnterFn> = self
                .lib
                .get(b"krun_start_enter\0")
                .context("missing symbol krun_start_enter")?;
            check_rc("krun_start_enter", f(ctx_id))
        }
    }
}

fn check_rc(fn_name: &str, rc: i32) -> Result<()> {
    if rc == 0 {
        Ok(())
    } else {
        bail!("{} failed with error code {} (errno={})", fn_name, rc, -rc)
    }
}

fn path_to_cstring(path: &Path) -> Result<CString> {
    let s = path
        .to_str()
        .with_context(|| format!("path is not valid UTF-8: {}", path.display()))?;
    CString::new(s).with_context(|| format!("path contains interior NUL byte: {}", s))
}

/// Directories where `libkrun` and `libkrunfw` may reside (including user-local `~/.local/lib`).
pub fn extra_library_search_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(home) = dirs::home_dir() {
        dirs.push(home.join(".local").join("lib"));
        dirs.push(home.join(".local").join("lib64"));
    }
    dirs.push(PathBuf::from("/usr/local/lib"));
    dirs.push(PathBuf::from("/usr/local/lib64"));
    dirs.push(PathBuf::from("/opt/homebrew/lib"));
    dirs
}

fn candidate_libkrun_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(explicit) = std::env::var("KRUNBOX_LIBKRUN_PATH") {
        if !explicit.is_empty() {
            paths.push(PathBuf::from(explicit));
        }
    }

    #[cfg(target_os = "linux")]
    let names = &["libkrun.so.1", "libkrun.so"];
    #[cfg(target_os = "macos")]
    let names = &["libkrun.dylib", "libkrun.1.dylib"];
    #[cfg(target_os = "windows")]
    let names = &["krun.dll", "libkrun.dll"];
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    let names = &["libkrun.so"];

    for name in names {
        paths.push(PathBuf::from(name));
    }

    let mut dirs = extra_library_search_dirs();
    dirs.extend([
        PathBuf::from("/usr/lib"),
        PathBuf::from("/usr/lib64"),
        PathBuf::from("/usr/lib/x86_64-linux-gnu"),
        PathBuf::from("/usr/lib/aarch64-linux-gnu"),
    ]);

    for dir in dirs {
        for name in names {
            let p = dir.join(name);
            if p.exists() {
                paths.push(p);
            }
        }
    }
    paths
}
