use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use flate2::bufread::GzDecoder;
use futures_util::StreamExt;
use owo_colors::OwoColorize;
use sha2::{Digest, Sha256};
use tar::{Archive, EntryType};

use crate::cli::InitArgs;
use crate::config::{
    discover_guest_binary, host_alpine_arch, musl_target_for_arch, KrunboxPaths, RootfsMetadata,
};
use crate::ui::{self, StatusCard, Tone};

const ALPINE_MIRROR: &str = "https://dl-cdn.alpinelinux.org/alpine";

/// Default developer toolchain installed into the Alpine microVM rootfs.
const DEFAULT_PACKAGES: &[&str] = &[
    "ca-certificates-bundle",
    "git",
    "bash",
    "curl",
    "python3",
    "nodejs",
];

pub async fn run(paths: &KrunboxPaths, args: &InitArgs, show_banner: bool) -> Result<()> {
    if show_banner {
        ui::print_banner();
    }

    let arch = args
        .arch
        .clone()
        .unwrap_or_else(|| host_alpine_arch().to_string());
    let branch = alpine_branch_from_version(&args.alpine_version)?;
    let rootfs_dir = paths.rootfs_dir();

    StatusCard::new("Rootfs Initialization Plan")
        .row(
            "Alpine Release",
            format!("{} ({} / {})", args.alpine_version, branch, arch),
            Tone::Accent,
        )
        .row(
            "Toolchain",
            if args.minimal {
                "Minimal (BusyBox only)".to_string()
            } else {
                DEFAULT_PACKAGES.join(", ")
            },
            Tone::Normal,
        )
        .row("Target Rootfs", rootfs_dir.display().to_string(), Tone::Muted)
        .print();
    println!();

    if rootfs_dir.exists() && !args.force {
        if let Some(meta) = paths.load_rootfs_metadata() {
            ui::print_check_pass(
                "Already Initialized",
                &format!(
                    "Alpine {} ({}, {} packages)",
                    meta.alpine_version,
                    meta.arch,
                    meta.packages.len()
                ),
            );
            ui::print_hint("Pass `--force` to re-download and rebuild the rootfs.");
            println!();
            return Ok(());
        }
    }

    paths.ensure_base_dirs()?;

    let client = reqwest::Client::builder()
        .user_agent(format!("krunbox/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .context("failed to build HTTP client")?;

    ui::print_section("Preparing Alpine MicroVM Rootfs");
    println!();

    // 1. Download and verify Alpine minirootfs tarball
    let tarball_name = format!("alpine-minirootfs-{}-{}.tar.gz", args.alpine_version, arch);
    let tarball_url = format!(
        "{}/{}/releases/{}/{}",
        ALPINE_MIRROR, branch, arch, tarball_name
    );
    let sha_url = format!("{}.sha256", tarball_url);
    let cached_tarball = paths.cache_dir().join(&tarball_name);

    let expected_sha = fetch_expected_sha256(&client, &sha_url).await.ok();
    if cached_tarball.is_file() {
        let verified = expected_sha
            .as_deref()
            .map(|exp| sha256_file(&cached_tarball).map(|h| h == exp).unwrap_or(false))
            .unwrap_or(true);
        if verified {
            ui::print_check_pass("Minirootfs Cache", &format!("using cached {}", tarball_name));
        } else {
            ui::print_check_warn("Minirootfs Cache", "checksum mismatch, re-downloading");
            download_file(&client, &tarball_url, &cached_tarball, &tarball_name).await?;
        }
    } else {
        download_file(&client, &tarball_url, &cached_tarball, &tarball_name).await?;
    }

    if let Some(expected) = expected_sha {
        let actual = sha256_file(&cached_tarball)?;
        if actual != expected {
            let _ = fs::remove_file(&cached_tarball);
            bail!(
                "SHA-256 verification failed for {}: expected {}, got {}",
                tarball_name,
                expected,
                actual
            );
        }
        ui::print_check_pass("Checksum Verified", &format!("sha256:{}...", &actual[..16]));
    }

    // 2. Stage rootfs in a temporary directory for atomic replacement
    let staging_dir = paths.data_dir.join("rootfs.staging");
    if staging_dir.exists() {
        fs::remove_dir_all(&staging_dir)
            .with_context(|| format!("failed to clean staging dir {}", staging_dir.display()))?;
    }
    fs::create_dir_all(&staging_dir)?;

    let sp = ui::spinner("Extracting Alpine minirootfs...");
    let extracted_count = extract_tar_gz(&cached_tarball, &staging_dir, false)?;
    sp.finish_and_clear();
    ui::print_check_pass(
        "Minirootfs Extracted",
        &format!("{} filesystem entries unpacked", extracted_count),
    );

    // 3. Resolve & install requested Alpine packages (git, bash, curl, python3, nodejs)
    let mut installed_packages: Vec<String> = Vec::new();
    if !args.minimal {
        let sp = ui::spinner("Fetching Alpine APKINDEX (main + community)...");
        let index = fetch_alpine_index(&client, &branch, &arch).await?;
        let resolved = resolve_apk_dependencies(&index, DEFAULT_PACKAGES)?;
        sp.finish_and_clear();
        ui::print_check_pass(
            "Package Resolution",
            &format!(
                "{} packages resolved for [{}]",
                resolved.len(),
                DEFAULT_PACKAGES.join(", ")
            ),
        );

        let apk_cache_dir = paths.cache_dir().join("apk").join(&branch).join(&arch);
        fs::create_dir_all(&apk_cache_dir)?;

        let pb = ui::count_progress_bar(resolved.len() as u64, "Installing Alpine packages");
        for pkg in &resolved {
            let filename = format!("{}-{}.apk", pkg.name, pkg.version);
            let local_apk = apk_cache_dir.join(&filename);
            if !local_apk.is_file() {
                let url = format!("{}/{}/{}/{}/{}", ALPINE_MIRROR, branch, pkg.repo, arch, filename);
                download_file_quiet(&client, &url, &local_apk).await.with_context(|| {
                    format!("failed to download package {} from {}", filename, url)
                })?;
            }
            extract_multi_stream_apk(&local_apk, &staging_dir)
                .with_context(|| format!("failed to unpack {}", filename))?;
            installed_packages.push(format!("{}={}", pkg.name, pkg.version));
            pb.inc(1);
        }
        pb.finish_and_clear();
        ui::print_check_pass(
            "Toolchain Installed",
            &format!(
                "{} packages unpacked (git, bash, curl, python3, nodejs)",
                resolved.len()
            ),
        );
    }

    // 4. Configure base guest environment inside rootfs
    configure_rootfs(&staging_dir, &branch, &installed_packages)?;
    ui::print_check_pass(
        "Guest Configuration",
        "created /workspace, /etc/resolv.conf, /etc/hosts, profile",
    );

    // 5. Inject statically-linked krunbox-guest binary into /sbin/krunbox-guest
    let guest_dest = staging_dir.join("sbin").join("krunbox-guest");
    let (guest_injected, guest_sha256) =
        if let Some(src) = discover_guest_binary(args.guest_bin.as_deref(), &arch) {
            fs::create_dir_all(staging_dir.join("sbin"))?;
            fs::copy(&src, &guest_dest).with_context(|| {
                format!(
                    "failed to copy guest binary {} -> {}",
                    src.display(),
                    guest_dest.display()
                )
            })?;
            set_executable(&guest_dest)?;
            let digest = sha256_file(&guest_dest)?;
            ui::print_check_pass(
                "Guest Agent Injected",
                &format!("/sbin/krunbox-guest ← {}", src.display()),
            );
            (true, Some(digest))
        } else {
            ui::print_check_warn(
                "Guest Agent Missing",
                "compiled krunbox-guest binary not found; skipped injection",
            );
            ui::print_hint(&format!(
                "Build it with: cargo build -p krunbox-guest --target {} --release && krunbox init --force",
                musl_target_for_arch(&arch)
            ));
            (false, None)
        };

    // 5b. Inject `strawberry` Agent OS toolbox if present in workspace (`./strawberry/strawberry`).
    if let Ok(cwd) = std::env::current_dir() {
        let strawberry_src = cwd.join("strawberry").join("strawberry");
        if strawberry_src.is_dir() {
            let pkg_dst = staging_dir.join("usr/local/lib/strawberry-pkg/strawberry");
            let bin_dst = staging_dir.join("usr/local/bin/strawberry");
            if copy_dir_tree(&strawberry_src, &pkg_dst).is_ok() {
                let _ = fs::create_dir_all(staging_dir.join("usr/local/bin"));
                let _ = fs::write(
                    &bin_dst,
                    "#!/bin/sh\nPYTHONPATH=/usr/local/lib/strawberry-pkg exec python3 -m strawberry.cli \"$@\"\n",
                );
                let _ = set_executable(&bin_dst);
                ui::print_check_pass(
                    "Strawberry Toolbox",
                    "installed /usr/local/bin/strawberry (crawler)",
                );
            }
        }
    }

    // 6. Write rootfs metadata and atomically swap staging -> rootfs
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let metadata = RootfsMetadata {
        alpine_version: args.alpine_version.clone(),
        arch: arch.clone(),
        packages: installed_packages,
        guest_injected,
        guest_sha256,
        initialized_epoch_secs: now,
    };
    let meta_json = serde_json::to_string_pretty(&metadata)?;
    fs::write(staging_dir.join(".krunbox-rootfs.json"), meta_json)?;

    if rootfs_dir.exists() {
        fs::remove_dir_all(&rootfs_dir)
            .with_context(|| format!("failed to replace existing rootfs {}", rootfs_dir.display()))?;
    }
    fs::rename(&staging_dir, &rootfs_dir).with_context(|| {
        format!(
            "failed to move staging rootfs {} -> {}",
            staging_dir.display(),
            rootfs_dir.display()
        )
    })?;

    println!();
    println!(
        "  {} {}",
        "INITIALIZED".black().on_bright_green().bold(),
        format!("Alpine microVM rootfs ready at {}", rootfs_dir.display()).bright_green()
    );
    println!();

    Ok(())
}

/// Convert an Alpine version like `"3.25.1"` into branch `"v3.25"`.
pub fn alpine_branch_from_version(version: &str) -> Result<String> {
    let mut parts = version.split('.');
    let major = parts
        .next()
        .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()));
    let minor = parts
        .next()
        .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()));
    match (major, minor) {
        (Some(maj), Some(min)) => Ok(format!("v{}.{}", maj, min)),
        _ => bail!(
            "invalid Alpine version '{}' (expected MAJOR.MINOR.PATCH, e.g. 3.25.1)",
            version
        ),
    }
}

async fn fetch_expected_sha256(client: &reqwest::Client, url: &str) -> Result<String> {
    let text = client
        .get(url)
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    let hash = text
        .split_whitespace()
        .next()
        .context("empty sha256 file")?
        .to_ascii_lowercase();
    if hash.len() != 64 {
        bail!("unexpected sha256 length: {}", hash.len());
    }
    Ok(hash)
}

async fn download_file(
    client: &reqwest::Client,
    url: &str,
    dest: &Path,
    label: &str,
) -> Result<()> {
    let resp = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("GET {} failed", url))?
        .error_for_status()
        .with_context(|| format!("HTTP error fetching {}", url))?;

    let total = resp.content_length().unwrap_or(0);
    let pb = if total > 0 {
        ui::download_progress_bar(total, format!("Downloading {}", label))
    } else {
        ui::spinner(format!("Downloading {}...", label))
    };

    let tmp = dest.with_extension("part");
    let mut file = File::create(&tmp)?;
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let data = chunk?;
        file.write_all(&data)?;
        pb.inc(data.len() as u64);
    }
    file.flush()?;
    pb.finish_and_clear();

    fs::rename(&tmp, dest)?;
    Ok(())
}

async fn download_file_quiet(client: &reqwest::Client, url: &str, dest: &Path) -> Result<()> {
    let bytes = client
        .get(url)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    let tmp = dest.with_extension("part");
    fs::write(&tmp, &bytes)?;
    fs::rename(&tmp, dest)?;
    Ok(())
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn configure_rootfs(rootfs: &Path, branch: &str, installed_packages: &[String]) -> Result<()> {
    for dir in [
        "workspace",
        "sbin",
        "tmp",
        "proc",
        "sys",
        "dev",
        "root",
        "etc/apk",
        "etc/profile.d",
        "etc/krunbox",
    ] {
        fs::create_dir_all(rootfs.join(dir))?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(rootfs.join("tmp"), fs::Permissions::from_mode(0o1777));
    }

    fs::write(
        rootfs.join("etc/resolv.conf"),
        "nameserver 1.1.1.1\nnameserver 8.8.8.8\n",
    )?;
    fs::write(
        rootfs.join("etc/hosts"),
        "127.0.0.1 localhost krunbox\n::1 localhost krunbox\n",
    )?;
    fs::write(rootfs.join("etc/hostname"), "krunbox\n")?;
    fs::write(
        rootfs.join("etc/apk/repositories"),
        format!(
            "{}/{}/main\n{}/{}/community\n",
            ALPINE_MIRROR, branch, ALPINE_MIRROR, branch
        ),
    )?;
    fs::write(
        rootfs.join("etc/profile.d/krunbox.sh"),
        "export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n\
         export HOME=/root\n\
         export PS1='[krunbox \\w]\\$ '\n\
         cd /workspace 2>/dev/null || true\n",
    )?;
    fs::write(
        rootfs.join("root/.gitconfig"),
        "[safe]\n\tdirectory = *\n[core]\n\thooksPath = /dev/null\n",
    )?;
    fs::write(
        rootfs.join("root/.curlrc"),
        "doh-url = https://1.1.1.1/dns-query\n",
    )?;
    fs::write(
        rootfs.join("etc/krunbox/packages.txt"),
        installed_packages.join("\n") + "\n",
    )?;

    Ok(())
}

fn set_executable(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn copy_dir_tree(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == "__pycache__" {
            continue;
        }
        let from = entry.path();
        let to = dst.join(&name);
        if from.is_dir() {
            copy_dir_tree(&from, &to)?;
        } else if from.is_file() {
            fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

/// Safely sanitize a tar entry path so it cannot escape `dest_root`.
fn sanitize_tar_path(dest_root: &Path, raw_path: &Path) -> Option<PathBuf> {
    let mut clean = PathBuf::new();
    for comp in raw_path.components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::RootDir | Component::Prefix(_) => {}
            Component::ParentDir => return None,
        }
    }
    if clean.as_os_str().is_empty() {
        None
    } else {
        Some(dest_root.join(clean))
    }
}

/// Extract a single `.tar.gz` stream into `dest_root`.
fn extract_tar_gz(archive_path: &Path, dest_root: &Path, skip_apk_meta: bool) -> Result<usize> {
    let file = File::open(archive_path)?;
    let reader = BufReader::new(file);
    let decoder = GzDecoder::new(reader);
    extract_tar_stream(decoder, dest_root, skip_apk_meta)
}

/// Extract an Alpine `.apk` archive (which consists of 2 or 3 concatenated `.tar.gz` streams:
/// signature, control metadata, and filesystem payload) into `dest_root`.
pub fn extract_multi_stream_apk(apk_path: &Path, dest_root: &Path) -> Result<usize> {
    let file = File::open(apk_path)?;
    let mut reader = BufReader::new(file);
    let mut total_extracted = 0usize;

    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            break;
        }
        let mut decoder = GzDecoder::new(&mut reader);
        total_extracted += extract_tar_stream(&mut decoder, dest_root, true)?;
        // Drain any trailing tar padding and the gzip member footer so `reader`
        // is positioned cleanly at the start of the next concatenated gzip stream.
        io::copy(&mut decoder, &mut io::sink())?;
    }

    Ok(total_extracted)
}

fn extract_tar_stream<R: Read>(
    reader: R,
    dest_root: &Path,
    skip_apk_meta: bool,
) -> Result<usize> {
    let mut archive = Archive::new(reader);
    let mut count = 0usize;

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let entry_path = entry.path()?.into_owned();

        // Skip Alpine package metadata files at archive root (.PKGINFO, .SIGN.*, .post-install, etc.)
        if skip_apk_meta {
            if let Some(first_comp) = entry_path.components().find_map(|c| match c {
                Component::Normal(s) => Some(s.to_string_lossy().to_string()),
                _ => None,
            }) {
                if first_comp.starts_with('.') {
                    continue;
                }
            }
        }

        let Some(dest_path) = sanitize_tar_path(dest_root, &entry_path) else {
            continue;
        };

        let entry_type = entry.header().entry_type();
        let mode = entry.header().mode().ok();

        match entry_type {
            EntryType::Directory => {
                fs::create_dir_all(&dest_path)?;
                #[cfg(unix)]
                if let Some(m) = mode {
                    use std::os::unix::fs::PermissionsExt;
                    // Keep owner rwx so subsequent extraction into read-only dirs still works.
                    let safe_mode = (m & 0o7777) | 0o700;
                    let _ = fs::set_permissions(&dest_path, fs::Permissions::from_mode(safe_mode));
                }
                count += 1;
            }
            EntryType::Regular | EntryType::Continuous => {
                if let Some(parent) = dest_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                // Remove existing file/symlink first so replacing a BusyBox symlink does not
                // write through into /bin/busybox.
                remove_if_exists(&dest_path)?;
                let mut out = File::create(&dest_path).with_context(|| {
                    format!("failed to create extracted file {}", dest_path.display())
                })?;
                io::copy(&mut entry, &mut out)?;
                #[cfg(unix)]
                if let Some(m) = mode {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&dest_path, fs::Permissions::from_mode(m & 0o7777));
                }
                count += 1;
            }
            EntryType::Symlink => {
                if let Some(target) = entry.link_name()? {
                    if let Some(parent) = dest_path.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    remove_if_exists(&dest_path)?;
                    #[cfg(unix)]
                    std::os::unix::fs::symlink(target.as_ref(), &dest_path)?;
                    count += 1;
                }
            }
            EntryType::Link => {
                if let Some(target) = entry.link_name()? {
                    if let Some(target_dest) = sanitize_tar_path(dest_root, target.as_ref()) {
                        if let Some(parent) = dest_path.parent() {
                            fs::create_dir_all(parent)?;
                        }
                        remove_if_exists(&dest_path)?;
                        if target_dest.exists() {
                            fs::hard_link(&target_dest, &dest_path).or_else(|_| {
                                fs::copy(&target_dest, &dest_path).map(|_| ())
                            })?;
                            count += 1;
                        }
                    }
                }
            }
            // Skip character/block devices and FIFOs cleanly during unprivileged extraction.
            EntryType::Char | EntryType::Block | EntryType::Fifo => {}
            _ => {}
        }
    }

    Ok(count)
}

fn remove_if_exists(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
                fs::remove_dir_all(path)?;
            } else {
                fs::remove_file(path)?;
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Parsed Alpine APKINDEX package record.
#[derive(Debug, Clone)]
pub struct ApkPackage {
    pub name: String,
    pub version: String,
    pub repo: String,
    pub depends: Vec<String>,
    pub provides: Vec<String>,
}

/// Combined Alpine package index across `main` and `community`.
#[derive(Debug, Default)]
pub struct ApkIndex {
    pub by_name: HashMap<String, ApkPackage>,
    pub providers: HashMap<String, Vec<String>>,
}

impl ApkIndex {
    pub fn insert(&mut self, pkg: ApkPackage) {
        let name = pkg.name.clone();
        self.providers
            .entry(name.clone())
            .or_default()
            .push(name.clone());
        for prov in &pkg.provides {
            let key = strip_version_constraint(prov);
            if !key.is_empty() {
                self.providers
                    .entry(key.to_string())
                    .or_default()
                    .push(name.clone());
            }
        }
        self.by_name.insert(name, pkg);
    }
}

async fn fetch_alpine_index(
    client: &reqwest::Client,
    branch: &str,
    arch: &str,
) -> Result<ApkIndex> {
    let mut index = ApkIndex::default();
    for repo in ["main", "community"] {
        let url = format!("{}/{}/{}/{}/APKINDEX.tar.gz", ALPINE_MIRROR, branch, repo, arch);
        let bytes = client
            .get(&url)
            .send()
            .await
            .with_context(|| format!("failed to fetch {}", url))?
            .error_for_status()
            .with_context(|| format!("HTTP error fetching {}", url))?
            .bytes()
            .await?;

        let text = extract_apkindex_text(&bytes)?;
        parse_apkindex_into(&text, repo, &mut index);
    }
    Ok(index)
}

fn extract_apkindex_text(tar_gz_bytes: &[u8]) -> Result<String> {
    let mut reader = BufReader::new(tar_gz_bytes);
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            break;
        }
        let mut decoder = GzDecoder::new(&mut reader);
        {
            let mut archive = Archive::new(&mut decoder);
            for entry_res in archive.entries()? {
                let mut entry = entry_res?;
                let path = entry.path()?;
                if path.file_name().and_then(|n| n.to_str()) == Some("APKINDEX") {
                    let mut content = String::new();
                    entry.read_to_string(&mut content)?;
                    return Ok(content);
                }
            }
        }
        // Drain remainder of this gzip member before advancing to the next stream.
        io::copy(&mut decoder, &mut io::sink())?;
    }
    bail!("APKINDEX entry not found in APKINDEX.tar.gz")
}

/// Parse raw Alpine `APKINDEX` text into an [`ApkIndex`].
pub fn parse_apkindex_into(content: &str, repo: &str, index: &mut ApkIndex) {
    for stanza in content.split("\n\n") {
        let mut name = None;
        let mut version = None;
        let mut depends = Vec::new();
        let mut provides = Vec::new();

        for line in stanza.lines() {
            if let Some(val) = line.strip_prefix("P:") {
                name = Some(val.trim().to_string());
            } else if let Some(val) = line.strip_prefix("V:") {
                version = Some(val.trim().to_string());
            } else if let Some(val) = line.strip_prefix("D:") {
                depends.extend(val.split_whitespace().map(|s| s.to_string()));
            } else if let Some(val) = line.strip_prefix("p:") {
                provides.extend(val.split_whitespace().map(|s| s.to_string()));
            }
        }

        if let (Some(name), Some(version)) = (name, version) {
            index.insert(ApkPackage {
                name,
                version,
                repo: repo.to_string(),
                depends,
                provides,
            });
        }
    }
}

/// Strip Alpine dependency version operators (`=`, `>=`, `<=`, `>`, `<`, `~`).
fn strip_version_constraint(dep: &str) -> &str {
    let idx = dep
        .find(['=', '>', '<', '~'])
        .unwrap_or(dep.len());
    &dep[..idx]
}

/// Resolve transitive dependencies for the requested root package names.
pub fn resolve_apk_dependencies(index: &ApkIndex, roots: &[&str]) -> Result<Vec<ApkPackage>> {
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();

    for &root in roots {
        if !index.by_name.contains_key(root) {
            bail!("requested Alpine package '{}' not found in APKINDEX", root);
        }
        if visited.insert(root.to_string()) {
            queue.push_back(root.to_string());
        }
    }

    // Packages already provided by alpine-minirootfs that we don't need to re-download
    // unless explicitly requested.
    let base_provided: BTreeSet<&str> = ["musl", "busybox", "alpine-baselayout", "alpine-keys"]
        .into_iter()
        .collect();

    while let Some(pkg_name) = queue.pop_front() {
        let Some(pkg) = index.by_name.get(&pkg_name) else {
            continue;
        };
        for raw_dep in &pkg.depends {
            // Skip negative conflict constraints (e.g., `!busybox-binsh`)
            if raw_dep.starts_with('!') {
                continue;
            }
            let dep_key = strip_version_constraint(raw_dep);
            if dep_key.is_empty() || dep_key.starts_with('/') {
                continue;
            }
            let resolved_name = if index.by_name.contains_key(dep_key) {
                Some(dep_key.to_string())
            } else {
                index.providers.get(dep_key).and_then(|candidates| {
                    // Prefer already-visited or base-provided candidates, else deterministic first.
                    candidates
                        .iter()
                        .find(|c| visited.contains(*c) || base_provided.contains(c.as_str()))
                        .or_else(|| candidates.first())
                        .cloned()
                })
            };

            if let Some(target) = resolved_name {
                if !base_provided.contains(target.as_str()) && visited.insert(target.clone()) {
                    queue.push_back(target);
                }
            }
        }
    }

    let ordered: BTreeMap<String, ApkPackage> = visited
        .into_iter()
        .filter_map(|name| index.by_name.get(&name).cloned().map(|p| (name, p)))
        .collect();

    Ok(ordered.into_values().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;

    #[test]
    fn alpine_branch_parsing() {
        assert_eq!(alpine_branch_from_version("3.25.1").unwrap(), "v3.25");
        assert_eq!(alpine_branch_from_version("3.21.3").unwrap(), "v3.21");
        assert!(alpine_branch_from_version("invalid").is_err());
    }

    #[test]
    fn apkindex_parsing_and_transitive_resolution() {
        let sample = "\
P:git
V:2.47.0-r0
D:so:libcurl.so.4 so:libc.musl-x86_64.so.1 !old-git

P:libcurl
V:8.11.0-r0
p:so:libcurl.so.4=4.8.0
D:so:libssl.so.3>=3.0

P:libssl3
V:3.3.2-r0
p:so:libssl.so.3=3

P:musl
V:1.2.5-r0
p:so:libc.musl-x86_64.so.1=1
";
        let mut idx = ApkIndex::default();
        parse_apkindex_into(sample, "main", &mut idx);

        let pkgs = resolve_apk_dependencies(&idx, &["git"]).unwrap();
        let names: Vec<&str> = pkgs.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["git", "libcurl", "libssl3"]);
    }

    #[test]
    fn multi_stream_apk_extracts_payload_and_skips_metadata() {
        let tmp = std::env::temp_dir().join(format!(
            "krunbox-apk-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let apk_path = tmp.join("sample.apk");
        let mut combined = Vec::new();

        // Stream 1: signature stream (.SIGN.RSA.test)
        {
            let mut gz = GzEncoder::new(Vec::new(), Compression::default());
            {
                let mut builder = tar::Builder::new(&mut gz);
                let data = b"fake-signature";
                let mut header = tar::Header::new_gnu();
                header.set_size(data.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder.append_data(&mut header, ".SIGN.RSA.test", &data[..]).unwrap();
                builder.finish().unwrap();
            }
            combined.extend(gz.finish().unwrap());
        }

        // Stream 2: control stream (.PKGINFO)
        {
            let mut gz = GzEncoder::new(Vec::new(), Compression::default());
            {
                let mut builder = tar::Builder::new(&mut gz);
                let data = b"pkgname = sample\n";
                let mut header = tar::Header::new_gnu();
                header.set_size(data.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder.append_data(&mut header, ".PKGINFO", &data[..]).unwrap();
                builder.finish().unwrap();
            }
            combined.extend(gz.finish().unwrap());
        }

        // Stream 3: data stream (usr/bin/hello)
        {
            let mut gz = GzEncoder::new(Vec::new(), Compression::default());
            {
                let mut builder = tar::Builder::new(&mut gz);
                let data = b"#!/bin/sh\necho hi\n";
                let mut header = tar::Header::new_gnu();
                header.set_size(data.len() as u64);
                header.set_mode(0o755);
                header.set_cksum();
                builder.append_data(&mut header, "usr/bin/hello", &data[..]).unwrap();
                builder.finish().unwrap();
            }
            combined.extend(gz.finish().unwrap());
        }

        fs::write(&apk_path, &combined).unwrap();

        let rootfs = tmp.join("rootfs");
        fs::create_dir_all(&rootfs).unwrap();
        let extracted = extract_multi_stream_apk(&apk_path, &rootfs).unwrap();
        assert_eq!(extracted, 1);
        assert!(rootfs.join("usr/bin/hello").is_file());
        assert!(!rootfs.join(".PKGINFO").exists());
        assert!(!rootfs.join(".SIGN.RSA.test").exists());

        let _ = fs::remove_dir_all(&tmp);
    }
}
