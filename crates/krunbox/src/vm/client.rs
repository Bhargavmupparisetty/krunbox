use std::path::Path;

use anyhow::{bail, Context, Result};
use krunbox_proto::framing::async_io::{read_frame, write_frame};
use krunbox_proto::messages::{DirEntryInfo, GuestRequest, GuestResponse, SearchMatch};
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;

/// Result of executing a command inside the microVM.
#[derive(Debug, Clone)]
pub struct ExecResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
    pub timed_out: bool,
}

/// Result of reading a file inside `/workspace`.
#[derive(Debug, Clone)]
pub struct ReadFileResult {
    pub path: String,
    pub content: String,
    pub bytes_read: usize,
    pub total_bytes: u64,
    pub truncated: bool,
    pub is_binary: bool,
}

/// Result of syncing host files into `/workspace`.
#[derive(Debug, Clone)]
pub struct SyncInResult {
    pub files_extracted: usize,
    pub skipped_excluded: usize,
    pub baseline_commit: String,
}

/// Result of polling a background process inside the microVM.
#[derive(Debug, Clone)]
pub struct BgLogsResult {
    pub process_id: String,
    pub running: bool,
    pub exit_code: Option<i32>,
    pub logs: String,
}

/// Async host-to-guest RPC client speaking length-prefixed JSON over the `libkrun`
/// `virtio-vsock` UNIX domain socket bridge.
pub struct GuestClient {
    stream: UnixStream,
}

impl GuestClient {
    pub async fn connect(socket_path: &Path) -> Result<Self> {
        let stream = UnixStream::connect(socket_path)
            .await
            .with_context(|| {
                format!("failed to connect to vsock socket {}", socket_path.display())
            })?;
        Ok(Self { stream })
    }

    pub async fn ping(&mut self) -> Result<(String, String)> {
        write_frame(&mut self.stream, &GuestRequest::Ping).await?;
        match read_frame::<_, GuestResponse>(&mut self.stream).await? {
            Some(GuestResponse::Pong { version, workspace }) => Ok((version, workspace)),
            Some(GuestResponse::Error { code, message }) => {
                bail!("guest error [{}]: {}", code, message)
            }
            other => bail!("unexpected guest response to Ping: {:?}", other),
        }
    }

    pub async fn sync_in(
        &mut self,
        tar_bytes: &[u8],
        compressed: bool,
        clean: bool,
    ) -> Result<SyncInResult> {
        write_frame(
            &mut self.stream,
            &GuestRequest::SyncIn {
                payload_bytes: tar_bytes.len() as u64,
                compressed,
                clean,
            },
        )
        .await?;
        self.stream.write_all(tar_bytes).await?;
        self.stream.flush().await?;

        match read_frame::<_, GuestResponse>(&mut self.stream).await? {
            Some(GuestResponse::SyncInOk {
                files_extracted,
                skipped_excluded,
                baseline_commit,
            }) => Ok(SyncInResult {
                files_extracted,
                skipped_excluded,
                baseline_commit,
            }),
            Some(GuestResponse::Error { code, message }) => {
                bail!("guest sync_in error [{}]: {}", code, message)
            }
            other => bail!("unexpected guest response to SyncIn: {:?}", other),
        }
    }

    pub async fn exec(&mut self, command: &str, timeout_secs: u64) -> Result<ExecResult> {
        write_frame(
            &mut self.stream,
            &GuestRequest::Exec {
                command: command.to_string(),
                timeout_secs,
            },
        )
        .await?;

        match read_frame::<_, GuestResponse>(&mut self.stream).await? {
            Some(GuestResponse::ExecOk {
                exit_code,
                stdout,
                stderr,
                duration_ms,
                timed_out,
            }) => Ok(ExecResult {
                exit_code,
                stdout,
                stderr,
                duration_ms,
                timed_out,
            }),
            Some(GuestResponse::Error { code, message }) => {
                bail!("guest exec error [{}]: {}", code, message)
            }
            other => bail!("unexpected guest response to Exec: {:?}", other),
        }
    }

    pub async fn read_file(&mut self, path: &str, max_bytes: usize) -> Result<ReadFileResult> {
        write_frame(
            &mut self.stream,
            &GuestRequest::ReadFile {
                path: path.to_string(),
                max_bytes,
            },
        )
        .await?;

        match read_frame::<_, GuestResponse>(&mut self.stream).await? {
            Some(GuestResponse::ReadFileOk {
                path,
                content,
                bytes_read,
                total_bytes,
                truncated,
                is_binary,
            }) => Ok(ReadFileResult {
                path,
                content,
                bytes_read,
                total_bytes,
                truncated,
                is_binary,
            }),
            Some(GuestResponse::Error { code, message }) => {
                bail!("guest read_file error [{}]: {}", code, message)
            }
            other => bail!("unexpected guest response to ReadFile: {:?}", other),
        }
    }

    pub async fn write_file(
        &mut self,
        path: &str,
        content: &str,
        create_dirs: bool,
    ) -> Result<(String, usize)> {
        write_frame(
            &mut self.stream,
            &GuestRequest::WriteFile {
                path: path.to_string(),
                content: content.to_string(),
                create_dirs,
            },
        )
        .await?;

        match read_frame::<_, GuestResponse>(&mut self.stream).await? {
            Some(GuestResponse::WriteFileOk {
                path,
                bytes_written,
            }) => Ok((path, bytes_written)),
            Some(GuestResponse::Error { code, message }) => {
                bail!("guest write_file error [{}]: {}", code, message)
            }
            other => bail!("unexpected guest response to WriteFile: {:?}", other),
        }
    }

    pub async fn list_dir(
        &mut self,
        path: &str,
        max_depth: usize,
    ) -> Result<(String, Vec<DirEntryInfo>, bool)> {
        write_frame(
            &mut self.stream,
            &GuestRequest::ListDir {
                path: path.to_string(),
                max_depth,
            },
        )
        .await?;

        match read_frame::<_, GuestResponse>(&mut self.stream).await? {
            Some(GuestResponse::ListDirOk {
                path,
                entries,
                truncated,
            }) => Ok((path, entries, truncated)),
            Some(GuestResponse::Error { code, message }) => {
                bail!("guest list_dir error [{}]: {}", code, message)
            }
            other => bail!("unexpected guest response to ListDir: {:?}", other),
        }
    }

    pub async fn search(
        &mut self,
        query: &str,
        path: &str,
        max_results: usize,
    ) -> Result<(Vec<SearchMatch>, bool)> {
        write_frame(
            &mut self.stream,
            &GuestRequest::Search {
                query: query.to_string(),
                path: path.to_string(),
                max_results,
            },
        )
        .await?;

        match read_frame::<_, GuestResponse>(&mut self.stream).await? {
            Some(GuestResponse::SearchOk { matches, truncated }) => Ok((matches, truncated)),
            Some(GuestResponse::Error { code, message }) => {
                bail!("guest search error [{}]: {}", code, message)
            }
            other => bail!("unexpected guest response to Search: {:?}", other),
        }
    }

    pub async fn bg_start(&mut self, command: &str) -> Result<(String, u32)> {
        write_frame(
            &mut self.stream,
            &GuestRequest::BgStart {
                command: command.to_string(),
            },
        )
        .await?;

        match read_frame::<_, GuestResponse>(&mut self.stream).await? {
            Some(GuestResponse::BgStartOk { process_id, pid }) => Ok((process_id, pid)),
            Some(GuestResponse::Error { code, message }) => {
                bail!("guest bg_start error [{}]: {}", code, message)
            }
            other => bail!("unexpected guest response to BgStart: {:?}", other),
        }
    }

    pub async fn bg_logs(&mut self, process_id: &str, tail_lines: usize) -> Result<BgLogsResult> {
        write_frame(
            &mut self.stream,
            &GuestRequest::BgLogs {
                process_id: process_id.to_string(),
                tail_lines,
            },
        )
        .await?;

        match read_frame::<_, GuestResponse>(&mut self.stream).await? {
            Some(GuestResponse::BgLogsOk {
                process_id,
                running,
                exit_code,
                logs,
            }) => Ok(BgLogsResult {
                process_id,
                running,
                exit_code,
                logs,
            }),
            Some(GuestResponse::Error { code, message }) => {
                bail!("guest bg_logs error [{}]: {}", code, message)
            }
            other => bail!("unexpected guest response to BgLogs: {:?}", other),
        }
    }

    pub async fn bg_stop(&mut self, process_id: &str) -> Result<bool> {
        write_frame(
            &mut self.stream,
            &GuestRequest::BgStop {
                process_id: process_id.to_string(),
            },
        )
        .await?;

        match read_frame::<_, GuestResponse>(&mut self.stream).await? {
            Some(GuestResponse::BgStopOk { stopped, .. }) => Ok(stopped),
            Some(GuestResponse::Error { code, message }) => {
                bail!("guest bg_stop error [{}]: {}", code, message)
            }
            other => bail!("unexpected guest response to BgStop: {:?}", other),
        }
    }

    pub async fn diff(&mut self) -> Result<(String, usize)> {
        write_frame(&mut self.stream, &GuestRequest::Diff).await?;

        match read_frame::<_, GuestResponse>(&mut self.stream).await? {
            Some(GuestResponse::DiffOk {
                diff,
                changed_files,
            }) => Ok((diff, changed_files)),
            Some(GuestResponse::Error { code, message }) => {
                bail!("guest diff error [{}]: {}", code, message)
            }
            other => bail!("unexpected guest response to Diff: {:?}", other),
        }
    }
}
