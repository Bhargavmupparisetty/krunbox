use std::fs::{self, File};
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context, Result};
use flate2::write::GzEncoder;
use flate2::Compression;
use krunbox_proto::exclude::ExclusionFilter;
use krunbox_proto::MAX_SYNC_BYTES;

/// Packaged airlock archive ready to stream over `vsock` into `/workspace`.
pub struct SyncArchive {
    pub bytes: Vec<u8>,
    pub files_included: usize,
    pub files_excluded: usize,
}

/// Package `paths` (resolved relative to `base_dir`) into a gzip-compressed tar archive
/// while strictly enforcing mandatory secret/hook exclusions and user-provided `extra_excludes`.
pub fn build_sync_tar_gz(
    base_dir: &Path,
    paths: &[String],
    extra_excludes: &[String],
) -> Result<SyncArchive> {
    let filter = ExclusionFilter::new(extra_excludes.to_vec());
    let base_canon = fs::canonicalize(base_dir)
        .with_context(|| format!("failed to canonicalize base dir {}", base_dir.display()))?;

    let effective_paths: Vec<String> = if paths.is_empty() {
        vec![".".to_string()]
    } else {
        paths.to_vec()
    };

    let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
    let mut files_included = 0usize;
    let mut files_excluded = 0usize;

    {
        let mut tar_builder = tar::Builder::new(&mut gz);
        tar_builder.follow_symlinks(false);

        for raw in &effective_paths {
            let rel = normalize_requested_path(raw)?;
            let host_target = if rel.as_os_str().is_empty() {
                base_canon.clone()
            } else {
                base_canon.join(&rel)
            };

            if !host_target.exists() {
                bail!("sync path does not exist: {}", raw);
            }

            let target_canon = fs::canonicalize(&host_target)
                .with_context(|| format!("failed to resolve sync path {}", raw))?;
            if !target_canon.starts_with(&base_canon) {
                bail!("refusing to sync path outside host project root: {}", raw);
            }

            walk_and_append(
                &host_target,
                &rel,
                &filter,
                &mut tar_builder,
                &mut files_included,
                &mut files_excluded,
            )?;
        }

        tar_builder.finish()?;
    }

    let bytes = gz.finish()?;
    if bytes.len() as u64 > MAX_SYNC_BYTES {
        bail!(
            "packaged sync archive ({} bytes) exceeds maximum allowed {} bytes",
            bytes.len(),
            MAX_SYNC_BYTES
        );
    }

    Ok(SyncArchive {
        bytes,
        files_included,
        files_excluded,
    })
}

fn normalize_requested_path(raw: &str) -> Result<PathBuf> {
    let p = Path::new(raw);
    if p.is_absolute() {
        bail!("sync paths must be relative to the project root: {}", raw);
    }
    let mut clean = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::ParentDir => bail!("path traversal ('..') not allowed in sync path: {}", raw),
            Component::RootDir | Component::Prefix(_) => {
                bail!("sync paths must be relative: {}", raw)
            }
        }
    }
    Ok(clean)
}

fn walk_and_append<W: std::io::Write>(
    host_path: &Path,
    rel_path: &Path,
    filter: &ExclusionFilter,
    builder: &mut tar::Builder<W>,
    files_included: &mut usize,
    files_excluded: &mut usize,
) -> Result<()> {
    if !rel_path.as_os_str().is_empty() && filter.is_excluded(rel_path) {
        *files_excluded += 1;
        return Ok(());
    }

    let meta = fs::symlink_metadata(host_path)
        .with_context(|| format!("stat failed for {}", host_path.display()))?;
    let ft = meta.file_type();

    if ft.is_dir() {
        let mut entries: Vec<_> = fs::read_dir(host_path)?
            .collect::<std::io::Result<Vec<_>>>()?;
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            let name = entry.file_name();
            let child_host = entry.path();
            let child_rel = if rel_path.as_os_str().is_empty() {
                PathBuf::from(&name)
            } else {
                rel_path.join(&name)
            };
            walk_and_append(
                &child_host,
                &child_rel,
                filter,
                builder,
                files_included,
                files_excluded,
            )?;
        }
    } else if ft.is_file() {
        let mut file = File::open(host_path)?;
        builder.append_file(rel_path, &mut file)?;
        *files_included += 1;
    } else if ft.is_symlink() {
        let target = fs::read_link(host_path)?;
        // Only package relative symlinks that cannot escape the project root.
        if !target.is_absolute() {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            builder.append_link(&mut header, rel_path, &target)?;
            *files_included += 1;
        } else {
            *files_excluded += 1;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use flate2::read::GzDecoder;
    use std::io::Cursor;

    use super::*;

    #[test]
    fn host_sync_archive_enforces_mandatory_secret_and_hook_exclusions() {
        let tmp = std::env::temp_dir().join(format!("krunbox-sync-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("src")).unwrap();
        fs::create_dir_all(tmp.join(".git/hooks")).unwrap();
        fs::create_dir_all(tmp.join("node_modules/left-pad")).unwrap();
        fs::create_dir_all(tmp.join("certs")).unwrap();

        fs::write(tmp.join("src/main.rs"), "fn main() {}\n").unwrap();
        fs::write(tmp.join("README.md"), "# hi\n").unwrap();
        fs::write(tmp.join(".env"), "API_KEY=secret\n").unwrap();
        fs::write(tmp.join(".env.local"), "LOCAL=secret\n").unwrap();
        fs::write(tmp.join(".git/hooks/pre-commit"), "#!/bin/sh\necho pwn\n").unwrap();
        fs::write(tmp.join("certs/tls.pem"), "PEM").unwrap();
        fs::write(tmp.join("certs/tls.key"), "KEY").unwrap();
        fs::write(tmp.join("id_rsa"), "SSH").unwrap();
        fs::write(tmp.join("node_modules/left-pad/index.js"), "module.exports = 1;\n").unwrap();

        let archive = build_sync_tar_gz(&tmp, &[".".to_string()], &[]).unwrap();
        assert_eq!(archive.files_included, 2);
        assert!(archive.files_excluded >= 7);

        let mut tar_entries = Vec::new();
        let dec = GzDecoder::new(Cursor::new(&archive.bytes));
        let mut reader = tar::Archive::new(dec);
        for entry in reader.entries().unwrap() {
            let e = entry.unwrap();
            tar_entries.push(e.path().unwrap().to_string_lossy().into_owned());
        }
        tar_entries.sort();
        assert_eq!(tar_entries, vec!["README.md", "src/main.rs"]);

        let _ = fs::remove_dir_all(&tmp);
    }
}
