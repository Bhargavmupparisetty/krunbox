use serde::{Deserialize, Serialize};

/// Request sent from the host CLI / MCP server to `krunbox-guest` over `AF_VSOCK`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum GuestRequest {
    /// Readiness health check.
    Ping,

    /// Stream a tar archive into `/workspace` and initialize a baseline git commit.
    ///
    /// Immediately after this JSON frame, the sender writes `payload_bytes` raw bytes
    /// (a tar or gzip-compressed tar archive) on the same stream.
    SyncIn {
        /// Exact byte length of the raw tar stream following this JSON frame.
        payload_bytes: u64,
        /// Whether the following tar stream is gzip-compressed.
        #[serde(default)]
        compressed: bool,
        /// Whether to wipe existing `/workspace` contents before extracting.
        #[serde(default = "default_true")]
        clean: bool,
    },

    /// Execute a shell command via `sh -c <command>` inside `/workspace`.
    Exec {
        command: String,
        #[serde(default = "default_timeout_secs")]
        timeout_secs: u64,
    },

    /// Read a file inside `/workspace` with a strict byte limit.
    ReadFile {
        path: String,
        #[serde(default = "default_read_max_bytes")]
        max_bytes: usize,
    },

    /// Write/create a UTF-8 text file strictly inside `/workspace`.
    WriteFile {
        path: String,
        content: String,
        #[serde(default = "default_true")]
        create_dirs: bool,
    },

    /// List entries inside `/workspace` (relative path, bounded depth).
    ListDir {
        #[serde(default = "default_dot")]
        path: String,
        #[serde(default = "default_list_depth")]
        max_depth: usize,
    },

    /// Search for a text substring recursively inside `/workspace`.
    Search {
        query: String,
        #[serde(default = "default_dot")]
        path: String,
        #[serde(default = "default_max_search_results")]
        max_results: usize,
    },

    /// Start a managed background process (e.g., dev server or watcher) inside `/workspace`.
    BgStart { command: String },

    /// Retrieve live status and recent combined stdout/stderr logs of a background process.
    BgLogs {
        process_id: String,
        #[serde(default = "default_tail_lines")]
        tail_lines: usize,
    },

    /// Terminate a managed background process and its entire process group.
    BgStop { process_id: String },

    /// Run `git add -N . && git diff` inside `/workspace` and return the unified patch.
    Diff,
}

/// Directory entry metadata returned by `ListDir`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirEntryInfo {
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
}

/// Search hit returned by `Search`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchMatch {
    pub path: String,
    pub line: usize,
    pub text: String,
}

/// Response returned from `krunbox-guest` to the host over `AF_VSOCK`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum GuestResponse {
    Pong {
        version: String,
        workspace: String,
    },
    SyncInOk {
        files_extracted: usize,
        skipped_excluded: usize,
        baseline_commit: String,
    },
    ExecOk {
        exit_code: i32,
        stdout: String,
        stderr: String,
        duration_ms: u64,
        timed_out: bool,
    },
    ReadFileOk {
        path: String,
        content: String,
        bytes_read: usize,
        total_bytes: u64,
        truncated: bool,
        is_binary: bool,
    },
    WriteFileOk {
        path: String,
        bytes_written: usize,
    },
    ListDirOk {
        path: String,
        entries: Vec<DirEntryInfo>,
        truncated: bool,
    },
    SearchOk {
        matches: Vec<SearchMatch>,
        truncated: bool,
    },
    BgStartOk {
        process_id: String,
        pid: u32,
    },
    BgLogsOk {
        process_id: String,
        running: bool,
        exit_code: Option<i32>,
        logs: String,
    },
    BgStopOk {
        process_id: String,
        stopped: bool,
    },
    DiffOk {
        diff: String,
        changed_files: usize,
    },
    Error {
        code: String,
        message: String,
    },
}

fn default_true() -> bool {
    true
}

fn default_dot() -> String {
    ".".to_string()
}

fn default_list_depth() -> usize {
    2
}

fn default_max_search_results() -> usize {
    50
}

fn default_tail_lines() -> usize {
    80
}

fn default_timeout_secs() -> u64 {
    crate::DEFAULT_EXEC_TIMEOUT_SECS
}

fn default_read_max_bytes() -> usize {
    crate::DEFAULT_READ_MAX_BYTES
}
