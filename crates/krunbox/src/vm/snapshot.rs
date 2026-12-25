//! Persistent named OS rootfs snapshots (`~/.local/share/krunbox/snapshots/<name>/`).
//!
//! Lets the LLM (or user) install packages (`apk`, `pip`, `npm`, Chromium), configure
//! toolchains, snapshot the entire microVM OS state, and restore/branch in milliseconds.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::config::KrunboxPaths;
use crate::vm::manager::clone_ephemeral_rootfs;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotMeta {
    pub name: String,
    pub description: String,
    pub created_epoch_secs: u64,
    pub source_session_id: String,
}

/// Validate a snapshot name (`[a-zA-Z0-9_-]{1,48}` — no slashes, dots, or traversal).
pub fn validate_snapshot_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 48 {
        bail!("snapshot name must be 1..=48 characters (got '{}')", name);
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        bail!(
            "snapshot name '{}' may only contain ASCII letters, digits, '-' and '_'",
            name
        );
    }
    Ok(())
}

pub fn snapshot_dir(paths: &KrunboxPaths, name: &str) -> Result<PathBuf> {
    validate_snapshot_name(name)?;
    Ok(paths.snapshots_dir().join(name))
}

pub fn snapshot_rootfs_dir(paths: &KrunboxPaths, name: &str) -> Result<PathBuf> {
    let dir = snapshot_dir(paths, name)?.join("rootfs");
    if !dir.is_dir() {
        bail!(
            "snapshot '{}' not found (run `krunbox snapshot list` to see available snapshots)",
            name
        );
    }
    Ok(dir)
}

/// Clone a live ephemeral rootfs into a persistent named OS snapshot (atomic staging swap).
pub fn save_snapshot(
    paths: &KrunboxPaths,
    live_rootfs: &Path,
    name: &str,
    description: &str,
    source_session_id: &str,
) -> Result<SnapshotMeta> {
    validate_snapshot_name(name)?;
    if !live_rootfs.is_dir() {
        bail!("live rootfs directory does not exist: {}", live_rootfs.display());
    }

    let snaps_root = paths.snapshots_dir();
    fs::create_dir_all(&snaps_root)?;

    let staging = snaps_root.join(format!(".staging-{}-{}", name, std::process::id()));
    if staging.exists() {
        fs::remove_dir_all(&staging)?;
    }
    fs::create_dir_all(&staging)?;

    clone_ephemeral_rootfs(live_rootfs, &staging.join("rootfs"))
        .with_context(|| format!("failed to clone rootfs for snapshot '{}'", name))?;

    let meta = SnapshotMeta {
        name: name.to_string(),
        description: description.to_string(),
        created_epoch_secs: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        source_session_id: source_session_id.to_string(),
    };
    fs::write(
        staging.join("snapshot.json"),
        serde_json::to_string_pretty(&meta)?,
    )?;

    let final_dir = snaps_root.join(name);
    if final_dir.exists() {
        fs::remove_dir_all(&final_dir)?;
    }
    fs::rename(&staging, &final_dir)?;

    Ok(meta)
}

/// List all saved OS snapshots sorted newest-first.
pub fn list_snapshots(paths: &KrunboxPaths) -> Result<Vec<SnapshotMeta>> {
    let snaps_root = paths.snapshots_dir();
    if !snaps_root.is_dir() {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    for entry in fs::read_dir(&snaps_root)? {
        let entry = entry?;
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let meta_path = dir.join("snapshot.json");
        if let Ok(text) = fs::read_to_string(&meta_path) {
            if let Ok(meta) = serde_json::from_str::<SnapshotMeta>(&text) {
                out.push(meta);
            }
        }
    }
    out.sort_by_key(|a| std::cmp::Reverse(a.created_epoch_secs));
    Ok(out)
}

/// Delete a saved snapshot by name.
pub fn delete_snapshot(paths: &KrunboxPaths, name: &str) -> Result<()> {
    let dir = snapshot_dir(paths, name)?;
    if !dir.is_dir() {
        bail!("snapshot '{}' does not exist", name);
    }
    fs::remove_dir_all(&dir)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_name_validation_rejects_traversal() {
        assert!(validate_snapshot_name("dev-env_1").is_ok());
        assert!(validate_snapshot_name("").is_err());
        assert!(validate_snapshot_name("../escape").is_err());
        assert!(validate_snapshot_name("a/b").is_err());
        assert!(validate_snapshot_name("bad space").is_err());
    }

    #[test]
    fn save_list_and_delete_snapshot_roundtrip() {
        let tmp = std::env::temp_dir().join(format!("krunbox-snap-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let paths = KrunboxPaths::resolve(Some(tmp.join("data")));
        let fake_live = tmp.join("live-rootfs");
        fs::create_dir_all(fake_live.join("workspace")).unwrap();
        fs::write(fake_live.join("workspace/marker.txt"), "saved-state\n").unwrap();

        let meta = save_snapshot(&paths, &fake_live, "py-dev", "Python + jq installed", "s1").unwrap();
        assert_eq!(meta.name, "py-dev");

        let all = list_snapshots(&paths).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].name, "py-dev");

        let restored = snapshot_rootfs_dir(&paths, "py-dev").unwrap();
        assert_eq!(
            fs::read_to_string(restored.join("workspace/marker.txt")).unwrap(),
            "saved-state\n"
        );

        delete_snapshot(&paths, "py-dev").unwrap();
        assert!(list_snapshots(&paths).unwrap().is_empty());

        let _ = fs::remove_dir_all(&tmp);
    }
}
