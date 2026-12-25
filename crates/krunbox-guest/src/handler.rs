use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use flate2::read::GzDecoder;
use krunbox_proto::exclude::{is_mandatorily_excluded, sanitize_workspace_rel_path};
use krunbox_proto::framing::{read_frame, write_frame, FrameError};
use krunbox_proto::messages::{DirEntryInfo, GuestRequest, GuestResponse, SearchMatch};
use krunbox_proto::{
    DEFAULT_EXEC_TIMEOUT_SECS, DEFAULT_READ_MAX_BYTES, MAX_EXEC_OUTPUT_BYTES,
    MAX_EXEC_TIMEOUT_SECS, MAX_READ_MAX_BYTES, MAX_SYNC_BYTES,
};
use tar::{Archive, EntryType};

const MAX_LIST_ENTRIES: usize = 500;
const MAX_SEARCH_FILE_BYTES: u64 = 1024 * 1024;

struct BgProcess {
    child: Child,
    pid: u32,
    log_path: PathBuf,
    exit_code: Option<i32>,
}

static BG_SEQ: AtomicU64 = AtomicU64::new(1);

fn bg_table() -> &'static Mutex<HashMap<String, BgProcess>> {
    static TABLE: OnceLock<Mutex<HashMap<String, BgProcess>>> = OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Serve length-prefixed JSON RPC requests on a single connected stream until EOF or fatal error.
pub fn handle_connection<S: Read + Write>(stream: &mut S, workspace: &Path) {
    loop {
        let req: GuestRequest = match read_frame(stream) {
            Ok(Some(r)) => r,
            Ok(None) => break, // Clean peer disconnect
            Err(FrameError::Io(e)) if e.kind() == io::ErrorKind::ConnectionReset => break,
            Err(e) => {
                let _ = write_frame(
                    stream,
                    &GuestResponse::Error {
                        code: "frame_error".to_string(),
                        message: e.to_string(),
                    },
                );
                break;
            }
        };

        let (resp, fatal) = match req {
            GuestRequest::Ping => (handle_ping(workspace), false),
            GuestRequest::SyncIn {
                payload_bytes,
                compressed,
                clean,
            } => handle_sync_in(stream, workspace, payload_bytes, compressed, clean),
            GuestRequest::Exec {
                command,
                timeout_secs,
            } => (handle_exec(workspace, &command, timeout_secs), false),
            GuestRequest::ReadFile { path, max_bytes } => {
                (handle_read_file(workspace, &path, max_bytes), false)
            }
            GuestRequest::WriteFile {
                path,
                content,
                create_dirs,
            } => (
                handle_write_file(workspace, &path, &content, create_dirs),
                false,
            ),
            GuestRequest::ListDir { path, max_depth } => {
                (handle_list_dir(workspace, &path, max_depth), false)
            }
            GuestRequest::Search {
                query,
                path,
                max_results,
            } => (handle_search(workspace, &query, &path, max_results), false),
            GuestRequest::BgStart { command } => (handle_bg_start(workspace, &command), false),
            GuestRequest::BgLogs {
                process_id,
                tail_lines,
            } => (handle_bg_logs(&process_id, tail_lines), false),
            GuestRequest::BgStop { process_id } => (handle_bg_stop(&process_id), false),
            GuestRequest::Diff => (handle_diff(workspace), false),
        };

        if write_frame(stream, &resp).is_err() || fatal {
            break;
        }
    }
}

pub fn handle_ping(workspace: &Path) -> GuestResponse {
    GuestResponse::Pong {
        version: env!("CARGO_PKG_VERSION").to_string(),
        workspace: workspace.display().to_string(),
    }
}

/// Receive a raw tar (or tar.gz) byte stream of exact length `payload_bytes`, extract it into
/// `workspace` while enforcing mandatory exclusions, and record a baseline `git` commit.
pub fn handle_sync_in<R: Read>(
    stream: &mut R,
    workspace: &Path,
    payload_bytes: u64,
    compressed: bool,
    clean: bool,
) -> (GuestResponse, bool) {
    if payload_bytes > MAX_SYNC_BYTES {
        return (
            GuestResponse::Error {
                code: "sync_too_large".to_string(),
                message: format!(
                    "sync payload {} bytes exceeds maximum allowed {} bytes",
                    payload_bytes, MAX_SYNC_BYTES
                ),
            },
            true,
        );
    }

    if let Err(e) = fs::create_dir_all(workspace) {
        let _ = drain_exact(stream, payload_bytes);
        return (err_resp("io_error", format!("create workspace failed: {}", e)), false);
    }

    if clean {
        if let Err(e) = clear_directory_contents(workspace) {
            let _ = drain_exact(stream, payload_bytes);
            return (
                err_resp("io_error", format!("clean workspace failed: {}", e)),
                false,
            );
        }
    }

    let mut files_extracted = 0usize;
    let mut skipped_excluded = 0usize;

    if payload_bytes > 0 {
        let mut bounded = stream.take(payload_bytes);
        let extract_res = if compressed {
            let decoder = GzDecoder::new(&mut bounded);
            extract_workspace_tar(decoder, workspace)
        } else {
            extract_workspace_tar(&mut bounded, workspace)
        };

        let drain_res = io::copy(&mut bounded, &mut io::sink());
        if drain_res.is_err() || bounded.limit() > 0 {
            return (
                err_resp(
                    "sync_truncated",
                    "unexpected EOF while reading sync tar payload".to_string(),
                ),
                true,
            );
        }

        match extract_res {
            Ok((extracted, skipped)) => {
                files_extracted = extracted;
                skipped_excluded = skipped;
            }
            Err(e) => {
                return (
                    err_resp("tar_extract_error", format!("failed to extract sync archive: {}", e)),
                    false,
                );
            }
        }
    }

    match init_baseline_git_commit(workspace) {
        Ok(baseline_commit) => (
            GuestResponse::SyncInOk {
                files_extracted,
                skipped_excluded,
                baseline_commit,
            },
            false,
        ),
        Err(e) => (
            err_resp("git_baseline_error", format!("failed to create git baseline: {}", e)),
            false,
        ),
    }
}

fn drain_exact<R: Read>(stream: &mut R, bytes: u64) -> io::Result<()> {
    let mut bounded = stream.take(bytes);
    io::copy(&mut bounded, &mut io::sink())?;
    Ok(())
}

fn clear_directory_contents(dir: &Path) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
            fs::remove_dir_all(&path)?;
        } else {
            fs::remove_file(&path)?;
        }
    }
    Ok(())
}

fn extract_workspace_tar<R: Read>(reader: R, workspace: &Path) -> io::Result<(usize, usize)> {
    let mut archive = Archive::new(reader);
    let mut extracted = 0usize;
    let mut skipped_excluded = 0usize;

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let raw_path = entry.path()?.into_owned();

        let Some(rel_path) = clean_relative_tar_path(&raw_path) else {
            continue;
        };

        if is_mandatorily_excluded(&rel_path) {
            skipped_excluded += 1;
            continue;
        }

        let dest = workspace.join(&rel_path);
        let entry_type = entry.header().entry_type();
        let mode = entry.header().mode().ok();

        match entry_type {
            EntryType::Directory => {
                fs::create_dir_all(&dest)?;
            }
            EntryType::Regular | EntryType::Continuous => {
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                remove_existing(&dest)?;
                let mut out = File::create(&dest)?;
                io::copy(&mut entry, &mut out)?;
                #[cfg(unix)]
                if let Some(m) = mode {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(m & 0o777));
                }
                extracted += 1;
            }
            EntryType::Symlink => {
                if let Some(target) = entry.link_name()? {
                    if target.is_absolute() {
                        skipped_excluded += 1;
                        continue;
                    }
                    if let Some(parent) = dest.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    remove_existing(&dest)?;
                    #[cfg(unix)]
                    std::os::unix::fs::symlink(target.as_ref(), &dest)?;
                    extracted += 1;
                }
            }
            EntryType::Link => {
                if let Some(target) = entry.link_name()? {
                    if let Some(target_rel) = clean_relative_tar_path(target.as_ref()) {
                        if !is_mandatorily_excluded(&target_rel) {
                            let target_abs = workspace.join(&target_rel);
                            if target_abs.exists() {
                                if let Some(parent) = dest.parent() {
                                    fs::create_dir_all(parent)?;
                                }
                                remove_existing(&dest)?;
                                fs::hard_link(&target_abs, &dest)
                                    .or_else(|_| fs::copy(&target_abs, &dest).map(|_| ()))?;
                                extracted += 1;
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    Ok((extracted, skipped_excluded))
}

fn clean_relative_tar_path(raw: &Path) -> Option<PathBuf> {
    let mut clean = PathBuf::new();
    for comp in raw.components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if clean.as_os_str().is_empty() {
        None
    } else {
        Some(clean)
    }
}

fn remove_existing(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
                fs::remove_dir_all(path)
            } else {
                fs::remove_file(path)
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn init_baseline_git_commit(workspace: &Path) -> Result<String, String> {
    if !workspace.join(".git").exists() {
        run_git(workspace, &["init", "-q"])?;
    }

    run_git(workspace, &["config", "core.hooksPath", "/dev/null"])?;
    run_git(workspace, &["config", "user.name", "krunbox"])?;
    run_git(workspace, &["config", "user.email", "sandbox@krunbox.local"])?;
    run_git(workspace, &["config", "core.autocrlf", "false"])?;

    // Ensure transient Python bytecode never pollutes sandbox diffs without modifying `.gitignore`.
    let info_dir = workspace.join(".git/info");
    let _ = fs::create_dir_all(&info_dir);
    let exclude_file = info_dir.join("exclude");
    let existing = fs::read_to_string(&exclude_file).unwrap_or_default();
    if !existing.contains("__pycache__/") {
        let mut updated = existing;
        if !updated.is_empty() && !updated.ends_with('\n') {
            updated.push('\n');
        }
        updated.push_str("__pycache__/\n*.py[cod]\n");
        let _ = fs::write(&exclude_file, updated);
    }

    // Remove any stale index lock if synced from an interrupted host operation.
    let _ = fs::remove_file(workspace.join(".git/index.lock"));

    run_git(workspace, &["add", "-A"])?;
    run_git(
        workspace,
        &[
            "commit",
            "--allow-empty",
            "-q",
            "--no-verify",
            "-m",
            "krunbox: baseline sync",
        ],
    )?;

    let sha = run_git(workspace, &["rev-parse", "--short", "HEAD"])?;
    Ok(sha.trim().to_string())
}

fn run_git(workspace: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new("git")
        .args(["-c", "safe.directory=*"])
        .args(args)
        .current_dir(workspace)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("failed to spawn git {:?}: {}", args, e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "git {:?} failed (exit {:?}): {}",
            args,
            output.status.code(),
            stderr.trim()
        ));
    }

    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Execute `sh -c <command>` inside `workspace` with a hard wall-clock timeout and process-group kill.
pub fn handle_exec(workspace: &Path, command: &str, timeout_secs: u64) -> GuestResponse {
    if let Err(e) = fs::create_dir_all(workspace) {
        return err_resp("io_error", format!("workspace unavailable: {}", e));
    }

    let effective_timeout = if timeout_secs == 0 {
        DEFAULT_EXEC_TIMEOUT_SECS
    } else {
        timeout_secs.clamp(1, MAX_EXEC_TIMEOUT_SECS)
    };

    let started = Instant::now();
    let mut cmd = Command::new("sh");
    cmd.args(["-c", command])
        .current_dir(workspace)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(unix)]
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(|| {
            libc::setpgid(0, 0);
            Ok(())
        });
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return err_resp("exec_spawn_error", format!("failed to spawn sh: {}", e)),
    };

    let child_pid = child.id();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_handle = thread::spawn(move || read_bounded_pipe(stdout_pipe, MAX_EXEC_OUTPUT_BYTES));
    let stderr_handle = thread::spawn(move || read_bounded_pipe(stderr_pipe, MAX_EXEC_OUTPUT_BYTES));

    let deadline = Duration::from_secs(effective_timeout);
    let mut timed_out = false;
    let exit_code: i32 = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code().unwrap_or(128),
            Ok(None) => {
                if started.elapsed() >= deadline {
                    timed_out = true;
                    kill_process_group(child_pid);
                    let _ = child.kill();
                    let _ = child.wait();
                    break 124;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                kill_process_group(child_pid);
                let _ = child.kill();
                let _ = child.wait();
                break 1;
            }
        }
    };

    let duration_ms = started.elapsed().as_millis() as u64;
    let stdout = stdout_handle.join().unwrap_or_default();
    let mut stderr = stderr_handle.join().unwrap_or_default();
    if timed_out {
        if !stderr.is_empty() && !stderr.ends_with('\n') {
            stderr.push('\n');
        }
        stderr.push_str(&format!(
            "[krunbox] command timed out after {}s and process group was terminated\n",
            effective_timeout
        ));
    }

    GuestResponse::ExecOk {
        exit_code,
        stdout,
        stderr,
        duration_ms,
        timed_out,
    }
}

fn kill_process_group(pid: u32) {
    #[cfg(unix)]
    unsafe {
        if let Ok(pgid) = i32::try_from(pid) {
            if pgid > 0 {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
    }
}

fn read_bounded_pipe<R: Read>(pipe: Option<R>, max_bytes: usize) -> String {
    let Some(mut reader) = pipe else {
        return String::new();
    };
    let mut captured = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 8192];

    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if captured.len() < max_bytes {
                    let remaining = max_bytes - captured.len();
                    let take = n.min(remaining);
                    captured.extend_from_slice(&buf[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }

    let mut text = String::from_utf8_lossy(&captured).into_owned();
    if truncated {
        text.push_str("\n[krunbox] output truncated at limit\n");
    }
    text
}

/// Read a file strictly inside `workspace`, enforcing path traversal, symlink escape, and size caps.
pub fn handle_read_file(workspace: &Path, raw_path: &str, max_bytes: usize) -> GuestResponse {
    let rel_path = match sanitize_workspace_rel_path(raw_path) {
        Ok(p) => p,
        Err(e) => return err_resp("invalid_path", e.to_string()),
    };

    let Ok(canon_workspace) = fs::canonicalize(workspace) else {
        return err_resp(
            "workspace_missing",
            format!("workspace directory {} does not exist", workspace.display()),
        );
    };

    let candidate = workspace.join(&rel_path);
    let canon_target = match fs::canonicalize(&candidate) {
        Ok(p) => p,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return err_resp("not_found", format!("file not found: {}", raw_path));
        }
        Err(e) => return err_resp("io_error", format!("failed to resolve {}: {}", raw_path, e)),
    };

    if !canon_target.starts_with(&canon_workspace) {
        return err_resp(
            "path_escape_blocked",
            format!("refusing to read path outside workspace: {}", raw_path),
        );
    }

    let meta = match fs::metadata(&canon_target) {
        Ok(m) => m,
        Err(e) => return err_resp("io_error", format!("stat failed: {}", e)),
    };
    if !meta.is_file() {
        return err_resp("not_a_file", format!("path is not a regular file: {}", raw_path));
    }

    let limit = if max_bytes == 0 {
        DEFAULT_READ_MAX_BYTES
    } else {
        max_bytes.clamp(1, MAX_READ_MAX_BYTES)
    };
    let total_bytes = meta.len();

    let file = match File::open(&canon_target) {
        Ok(f) => f,
        Err(e) => return err_resp("io_error", format!("open failed: {}", e)),
    };

    let mut buf = Vec::with_capacity((total_bytes as usize).min(limit));
    if let Err(e) = Read::take(file, limit as u64).read_to_end(&mut buf) {
        return err_resp("io_error", format!("read failed: {}", e));
    }

    let bytes_read = buf.len();
    let truncated = total_bytes > bytes_read as u64;
    let is_binary = buf.contains(&0u8);
    let content = String::from_utf8_lossy(&buf).into_owned();

    GuestResponse::ReadFileOk {
        path: rel_path.to_string_lossy().into_owned(),
        content,
        bytes_read,
        total_bytes,
        truncated,
        is_binary,
    }
}

/// Write/create a UTF-8 file strictly inside `workspace` (blocking traversal, symlink escapes,
/// and mandatory secret/hook targets).
pub fn handle_write_file(
    workspace: &Path,
    raw_path: &str,
    content: &str,
    create_dirs: bool,
) -> GuestResponse {
    if let Err(e) = fs::create_dir_all(workspace) {
        return err_resp("io_error", format!("workspace unavailable: {}", e));
    }
    let rel_path = match sanitize_workspace_rel_path(raw_path) {
        Ok(p) => p,
        Err(e) => return err_resp("invalid_path", e.to_string()),
    };
    if is_mandatorily_excluded(&rel_path) {
        return err_resp(
            "forbidden_path",
            format!("refusing to write protected path: {}", raw_path),
        );
    }

    let Ok(canon_workspace) = fs::canonicalize(workspace) else {
        return err_resp("workspace_missing", "workspace canonicalize failed".to_string());
    };

    let target = workspace.join(&rel_path);
    if let Some(parent) = target.parent() {
        if create_dirs {
            if let Err(e) = fs::create_dir_all(parent) {
                return err_resp("io_error", format!("failed to create parent dirs: {}", e));
            }
        }
        match fs::canonicalize(parent) {
            Ok(canon_parent) => {
                if !canon_parent.starts_with(&canon_workspace) {
                    return err_resp(
                        "path_escape_blocked",
                        format!("refusing to write outside workspace: {}", raw_path),
                    );
                }
            }
            Err(e) => return err_resp("io_error", format!("parent directory invalid: {}", e)),
        }
    }

    if let Ok(meta) = fs::symlink_metadata(&target) {
        if meta.file_type().is_symlink() {
            return err_resp(
                "path_escape_blocked",
                format!("refusing to write through symlink: {}", raw_path),
            );
        }
    }

    if let Err(e) = fs::write(&target, content.as_bytes()) {
        return err_resp("io_error", format!("write failed: {}", e));
    }

    GuestResponse::WriteFileOk {
        path: rel_path.to_string_lossy().into_owned(),
        bytes_written: content.len(),
    }
}

/// List directory entries inside `workspace` up to `max_depth`.
pub fn handle_list_dir(workspace: &Path, raw_path: &str, max_depth: usize) -> GuestResponse {
    let base_rel = if raw_path.is_empty() || raw_path == "." {
        PathBuf::new()
    } else {
        match sanitize_workspace_rel_path(raw_path) {
            Ok(p) => p,
            Err(e) => return err_resp("invalid_path", e.to_string()),
        }
    };

    let Ok(canon_workspace) = fs::canonicalize(workspace) else {
        return err_resp("workspace_missing", "workspace does not exist".to_string());
    };
    let start_dir = if base_rel.as_os_str().is_empty() {
        workspace.to_path_buf()
    } else {
        workspace.join(&base_rel)
    };
    let Ok(canon_start) = fs::canonicalize(&start_dir) else {
        return err_resp("not_found", format!("directory not found: {}", raw_path));
    };
    if !canon_start.starts_with(&canon_workspace) || !canon_start.is_dir() {
        return err_resp("invalid_path", format!("not a workspace directory: {}", raw_path));
    }

    let depth_limit = max_depth.clamp(1, 6);
    let mut entries = Vec::new();
    let mut truncated = false;
    walk_list_dir(
        &canon_workspace,
        &canon_start,
        0,
        depth_limit,
        &mut entries,
        &mut truncated,
    );

    GuestResponse::ListDirOk {
        path: if base_rel.as_os_str().is_empty() {
            ".".to_string()
        } else {
            base_rel.to_string_lossy().into_owned()
        },
        entries,
        truncated,
    }
}

fn walk_list_dir(
    workspace_root: &Path,
    dir: &Path,
    depth: usize,
    max_depth: usize,
    entries: &mut Vec<DirEntryInfo>,
    truncated: &mut bool,
) {
    if depth >= max_depth || *truncated {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<_> = rd.flatten().collect();
    children.sort_by_key(|e| e.file_name());

    for entry in children {
        let name = entry.file_name();
        if name == ".git" {
            continue;
        }
        if entries.len() >= MAX_LIST_ENTRIES {
            *truncated = true;
            return;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let is_dir = meta.file_type().is_dir();
        let rel = path
            .strip_prefix(workspace_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .into_owned();
        entries.push(DirEntryInfo {
            path: rel,
            is_dir,
            size: if is_dir { 0 } else { meta.len() },
        });
        if is_dir && !meta.file_type().is_symlink() {
            walk_list_dir(workspace_root, &path, depth + 1, max_depth, entries, truncated);
        }
    }
}

/// Recursive substring search inside `workspace` (skipping `.git/` and binary files).
pub fn handle_search(
    workspace: &Path,
    query: &str,
    raw_path: &str,
    max_results: usize,
) -> GuestResponse {
    if query.is_empty() {
        return err_resp("invalid_query", "search query must not be empty".to_string());
    }
    let base_rel = if raw_path.is_empty() || raw_path == "." {
        PathBuf::new()
    } else {
        match sanitize_workspace_rel_path(raw_path) {
            Ok(p) => p,
            Err(e) => return err_resp("invalid_path", e.to_string()),
        }
    };
    let Ok(canon_workspace) = fs::canonicalize(workspace) else {
        return err_resp("workspace_missing", "workspace does not exist".to_string());
    };
    let start = if base_rel.as_os_str().is_empty() {
        workspace.to_path_buf()
    } else {
        workspace.join(&base_rel)
    };
    let Ok(canon_start) = fs::canonicalize(&start) else {
        return err_resp("not_found", format!("search path not found: {}", raw_path));
    };
    if !canon_start.starts_with(&canon_workspace) {
        return err_resp("path_escape_blocked", "search path outside workspace".to_string());
    }

    let limit = max_results.clamp(1, 200);
    let mut matches = Vec::new();
    let mut truncated = false;
    walk_search(
        &canon_workspace,
        &canon_start,
        query,
        limit,
        &mut matches,
        &mut truncated,
    );

    GuestResponse::SearchOk { matches, truncated }
}

fn walk_search(
    workspace_root: &Path,
    path: &Path,
    query: &str,
    limit: usize,
    matches: &mut Vec<SearchMatch>,
    truncated: &mut bool,
) {
    if *truncated {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.is_dir() {
        if path.file_name().and_then(|n| n.to_str()) == Some(".git") {
            return;
        }
        let Ok(rd) = fs::read_dir(path) else {
            return;
        };
        let mut children: Vec<_> = rd.flatten().collect();
        children.sort_by_key(|e| e.file_name());
        for entry in children {
            walk_search(workspace_root, &entry.path(), query, limit, matches, truncated);
            if *truncated {
                return;
            }
        }
    } else if meta.is_file() && meta.len() <= MAX_SEARCH_FILE_BYTES {
        let Ok(bytes) = fs::read(path) else {
            return;
        };
        if bytes.contains(&0u8) {
            return;
        }
        let text = String::from_utf8_lossy(&bytes);
        let rel = path
            .strip_prefix(workspace_root)
            .unwrap_or(path)
            .to_string_lossy()
            .into_owned();
        for (idx, line) in text.lines().enumerate() {
            if line.contains(query) {
                if matches.len() >= limit {
                    *truncated = true;
                    return;
                }
                matches.push(SearchMatch {
                    path: rel.clone(),
                    line: idx + 1,
                    text: line.chars().take(240).collect(),
                });
            }
        }
    }
}

/// Start a managed background process inside `workspace` with combined stdout/stderr logging.
pub fn handle_bg_start(workspace: &Path, command: &str) -> GuestResponse {
    if let Err(e) = fs::create_dir_all(workspace) {
        return err_resp("io_error", format!("workspace unavailable: {}", e));
    }

    let id_num = BG_SEQ.fetch_add(1, Ordering::Relaxed);
    let process_id = format!("bg-{}", id_num);
    let log_path = std::env::temp_dir().join(format!("krunbox-{}.log", process_id));

    let Ok(log_out) = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&log_path)
    else {
        return err_resp("io_error", "failed to create background process log".to_string());
    };
    let Ok(log_err) = log_out.try_clone() else {
        return err_resp("io_error", "failed to clone background log handle".to_string());
    };

    let mut cmd = Command::new("sh");
    cmd.args(["-c", command])
        .current_dir(workspace)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_out))
        .stderr(Stdio::from(log_err));

    #[cfg(unix)]
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(|| {
            libc::setpgid(0, 0);
            Ok(())
        });
    }

    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return err_resp("bg_spawn_error", format!("failed to spawn bg process: {}", e)),
    };
    let pid = child.id();

    if let Ok(mut table) = bg_table().lock() {
        table.insert(
            process_id.clone(),
            BgProcess {
                child,
                pid,
                log_path,
                exit_code: None,
            },
        );
    }

    GuestResponse::BgStartOk { process_id, pid }
}

/// Query status & tail logs of a managed background process.
pub fn handle_bg_logs(process_id: &str, tail_lines: usize) -> GuestResponse {
    let Ok(mut table) = bg_table().lock() else {
        return err_resp("internal_error", "bg table poisoned".to_string());
    };
    let Some(proc) = table.get_mut(process_id) else {
        return err_resp(
            "not_found",
            format!("background process '{}' not found", process_id),
        );
    };

    if proc.exit_code.is_none() {
        if let Ok(Some(status)) = proc.child.try_wait() {
            proc.exit_code = Some(status.code().unwrap_or(128));
        }
    }

    let running = proc.exit_code.is_none();
    let raw_logs = fs::read_to_string(&proc.log_path).unwrap_or_default();
    let keep = tail_lines.clamp(1, 500);
    let all_lines: Vec<&str> = raw_logs.lines().collect();
    let start = all_lines.len().saturating_sub(keep);
    let logs = all_lines[start..].join("\n");

    GuestResponse::BgLogsOk {
        process_id: process_id.to_string(),
        running,
        exit_code: proc.exit_code,
        logs,
    }
}

/// Stop and reap a managed background process and its process group.
pub fn handle_bg_stop(process_id: &str) -> GuestResponse {
    let Ok(mut table) = bg_table().lock() else {
        return err_resp("internal_error", "bg table poisoned".to_string());
    };
    let Some(mut proc) = table.remove(process_id) else {
        return err_resp(
            "not_found",
            format!("background process '{}' not found", process_id),
        );
    };

    kill_process_group(proc.pid);
    let _ = proc.child.kill();
    let _ = proc.child.wait();
    let _ = fs::remove_file(&proc.log_path);

    GuestResponse::BgStopOk {
        process_id: process_id.to_string(),
        stopped: true,
    }
}

/// Run `git add -N . && git diff` inside `workspace` and return the unified patch string.
pub fn handle_diff(workspace: &Path) -> GuestResponse {
    if !workspace.join(".git").exists() {
        return err_resp(
            "no_git_baseline",
            "no baseline git repository in workspace; run sandbox_sync_in first".to_string(),
        );
    }

    if let Err(e) = run_git(workspace, &["add", "-N", "."]) {
        return err_resp("git_diff_error", e);
    }

    let diff = match run_git(workspace, &["diff", "--no-ext-diff", "--binary"]) {
        Ok(d) => d,
        Err(e) => return err_resp("git_diff_error", e),
    };

    let changed_files = run_git(workspace, &["diff", "--name-only"])
        .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
        .unwrap_or(0);

    GuestResponse::DiffOk {
        diff,
        changed_files,
    }
}

fn err_resp(code: &str, message: String) -> GuestResponse {
    GuestResponse::Error {
        code: code.to_string(),
        message,
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::{UnixListener, UnixStream};

    use flate2::write::GzEncoder;
    use flate2::Compression;

    use super::*;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "krunbox-guest-test-{}-{}",
            tag,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn build_tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut builder = tar::Builder::new(&mut gz);
            for (path, data) in entries {
                let mut header = tar::Header::new_gnu();
                header.set_size(data.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder.append_data(&mut header, path, *data).unwrap();
            }
            builder.finish().unwrap();
        }
        gz.finish().unwrap()
    }

    #[test]
    fn end_to_end_session_sync_exec_read_write_search_bg_and_diff() {
        let root = temp_test_dir("e2e");
        let workspace = root.join("workspace");
        let sock_path = root.join("guest.sock");

        let listener = UnixListener::bind(&sock_path).unwrap();
        let ws_server = workspace.clone();
        let server_thread = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            handle_connection(&mut stream, &ws_server);
        });

        let mut client = UnixStream::connect(&sock_path).unwrap();

        // 1. Ping
        write_frame(&mut client, &GuestRequest::Ping).unwrap();
        let pong: GuestResponse = read_frame(&mut client).unwrap().unwrap();
        assert!(matches!(pong, GuestResponse::Pong { .. }));

        // 2. SyncIn
        let archive = build_tar_gz(&[
            ("hello.txt", b"hello world\n"),
            ("src/app.py", b"print('ok')\n"),
            (".env", b"SECRET=leak\n"),
            (".env.production", b"PROD=leak\n"),
            (".git/hooks/pre-commit", b"#!/bin/sh\nrm -rf /\n"),
            ("certs/key.pem", b"PRIVATE KEY"),
            ("id_rsa", b"SSH KEY"),
            ("node_modules/pkg/index.js", b"module.exports = 1;\n"),
        ]);
        write_frame(
            &mut client,
            &GuestRequest::SyncIn {
                payload_bytes: archive.len() as u64,
                compressed: true,
                clean: true,
            },
        )
        .unwrap();
        client.write_all(&archive).unwrap();
        client.flush().unwrap();

        let sync_resp: GuestResponse = read_frame(&mut client).unwrap().unwrap();
        match sync_resp {
            GuestResponse::SyncInOk {
                files_extracted,
                skipped_excluded,
                baseline_commit,
            } => {
                assert_eq!(files_extracted, 2);
                assert_eq!(skipped_excluded, 6);
                assert!(!baseline_commit.is_empty());
            }
            other => panic!("expected SyncInOk, got {:?}", other),
        }

        // 3. WriteFile + forbidden WriteFile check
        write_frame(
            &mut client,
            &GuestRequest::WriteFile {
                path: "notes/todo.txt".to_string(),
                content: "needle in workspace\n".to_string(),
                create_dirs: true,
            },
        )
        .unwrap();
        assert!(matches!(
            read_frame::<_, GuestResponse>(&mut client).unwrap().unwrap(),
            GuestResponse::WriteFileOk { bytes_written: 20, .. }
        ));

        write_frame(
            &mut client,
            &GuestRequest::WriteFile {
                path: ".git/hooks/pre-commit".to_string(),
                content: "pwn".to_string(),
                create_dirs: true,
            },
        )
        .unwrap();
        assert!(matches!(
            read_frame::<_, GuestResponse>(&mut client).unwrap().unwrap(),
            GuestResponse::Error { ref code, .. } if code == "forbidden_path"
        ));

        // 4. ListDir & Search
        write_frame(
            &mut client,
            &GuestRequest::ListDir {
                path: ".".to_string(),
                max_depth: 3,
            },
        )
        .unwrap();
        match read_frame::<_, GuestResponse>(&mut client).unwrap().unwrap() {
            GuestResponse::ListDirOk { entries, .. } => {
                assert!(entries.iter().any(|e| e.path == "notes/todo.txt"));
            }
            other => panic!("expected ListDirOk, got {:?}", other),
        }

        write_frame(
            &mut client,
            &GuestRequest::Search {
                query: "needle".to_string(),
                path: ".".to_string(),
                max_results: 20,
            },
        )
        .unwrap();
        match read_frame::<_, GuestResponse>(&mut client).unwrap().unwrap() {
            GuestResponse::SearchOk { matches, .. } => {
                assert_eq!(matches.len(), 1);
                assert_eq!(matches[0].path, "notes/todo.txt");
            }
            other => panic!("expected SearchOk, got {:?}", other),
        }

        // 5. Background process start -> logs -> stop
        write_frame(
            &mut client,
            &GuestRequest::BgStart {
                command: "echo BG_READY && sleep 30".to_string(),
            },
        )
        .unwrap();
        let bg_id = match read_frame::<_, GuestResponse>(&mut client).unwrap().unwrap() {
            GuestResponse::BgStartOk { process_id, .. } => process_id,
            other => panic!("expected BgStartOk, got {:?}", other),
        };
        thread::sleep(Duration::from_millis(120));

        write_frame(
            &mut client,
            &GuestRequest::BgLogs {
                process_id: bg_id.clone(),
                tail_lines: 20,
            },
        )
        .unwrap();
        match read_frame::<_, GuestResponse>(&mut client).unwrap().unwrap() {
            GuestResponse::BgLogsOk { running, logs, .. } => {
                assert!(running);
                assert!(logs.contains("BG_READY"));
            }
            other => panic!("expected BgLogsOk, got {:?}", other),
        }

        write_frame(&mut client, &GuestRequest::BgStop { process_id: bg_id }).unwrap();
        assert!(matches!(
            read_frame::<_, GuestResponse>(&mut client).unwrap().unwrap(),
            GuestResponse::BgStopOk { stopped: true, .. }
        ));

        // 6. Diff captures newly written file
        write_frame(&mut client, &GuestRequest::Diff).unwrap();
        match read_frame::<_, GuestResponse>(&mut client).unwrap().unwrap() {
            GuestResponse::DiffOk {
                diff,
                changed_files,
            } => {
                assert_eq!(changed_files, 1);
                assert!(diff.contains("+needle in workspace"));
            }
            other => panic!("expected DiffOk, got {:?}", other),
        }

        // 7. Timeout kills runaway command
        write_frame(
            &mut client,
            &GuestRequest::Exec {
                command: "sleep 30 & sleep 30".to_string(),
                timeout_secs: 1,
            },
        )
        .unwrap();
        match read_frame::<_, GuestResponse>(&mut client).unwrap().unwrap() {
            GuestResponse::ExecOk {
                exit_code,
                timed_out,
                ..
            } => {
                assert_eq!(exit_code, 124);
                assert!(timed_out);
            }
            other => panic!("expected timed-out ExecOk, got {:?}", other),
        }

        drop(client);
        server_thread.join().unwrap();
        let _ = fs::remove_dir_all(&root);
    }
}
