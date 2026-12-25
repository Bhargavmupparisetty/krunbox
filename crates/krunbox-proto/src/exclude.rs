use std::path::{Component, Path, PathBuf};

use thiserror::Error;

/// Errors returned when validating workspace-relative paths.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PathPolicyError {
    #[error("path must not be empty")]
    EmptyPath,

    #[error("absolute paths are not allowed inside workspace: {0}")]
    AbsolutePath(String),

    #[error("path traversal ('..') is not allowed: {0}")]
    PathTraversal(String),

    #[error("path contains NUL byte")]
    NullByte,
}

/// Mandatory & user-configurable exclusion filter applied to `sandbox_sync_in` (on both host
/// and guest for defense-in-depth).
///
/// Non-negotiable mandatory exclusions (always enforced regardless of user configuration):
/// - `.env` and `.env.*`
/// - `.git/hooks/*` (and `.git/hooks`)
/// - `*.pem`
/// - `*.key`
/// - `id_rsa*`
/// - `node_modules/`
#[derive(Debug, Clone, Default)]
pub struct ExclusionFilter {
    extra_patterns: Vec<String>,
}

impl ExclusionFilter {
    pub fn new(extra_patterns: Vec<String>) -> Self {
        Self { extra_patterns }
    }

    /// Returns `true` if `rel_path` MUST be excluded from syncing into the microVM.
    pub fn is_excluded(&self, rel_path: &Path) -> bool {
        if is_mandatorily_excluded(rel_path) {
            return true;
        }
        let normalized = normalize_slashes(rel_path);
        self.extra_patterns
            .iter()
            .any(|pat| matches_extra_pattern(&normalized, pat))
    }

    /// Returns the human-readable reason if a path is blocked by mandatory security rules.
    pub fn mandatory_exclusion_reason(rel_path: &Path) -> Option<&'static str> {
        let components: Vec<String> = rel_path
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s.to_string_lossy().to_string()),
                _ => None,
            })
            .collect();

        if components.is_empty() {
            return None;
        }

        // 1. node_modules/ at any depth
        if components.iter().any(|seg| seg == "node_modules") {
            return Some("mandatory exclusion: node_modules/");
        }

        // 2. .git/hooks and .git/hooks/* at any depth
        for window in components.windows(2) {
            if window[0] == ".git" && window[1] == "hooks" {
                return Some("mandatory exclusion: .git/hooks/*");
            }
        }

        // 3. Filename-based secret exclusions on any path segment (so e.g. `secrets/.env`
        //    or `.env.local/foo` is blocked too).
        for seg in &components {
            let lower = seg.to_ascii_lowercase();
            if lower == ".env" || lower.starts_with(".env.") {
                return Some("mandatory exclusion: .env / .env.*");
            }
            if lower.ends_with(".pem") {
                return Some("mandatory exclusion: *.pem");
            }
            if lower.ends_with(".key") {
                return Some("mandatory exclusion: *.key");
            }
            if lower.starts_with("id_rsa") {
                return Some("mandatory exclusion: id_rsa*");
            }
        }

        None
    }
}

/// Returns `true` if `rel_path` violates any mandatory secret/hook exclusion rule.
pub fn is_mandatorily_excluded(rel_path: &Path) -> bool {
    ExclusionFilter::mandatory_exclusion_reason(rel_path).is_some()
}

/// Validate and normalize a relative path inside `/workspace`.
///
/// Rejects empty paths, absolute paths, NUL bytes, and any `..` component.
pub fn sanitize_workspace_rel_path(raw: &str) -> Result<PathBuf, PathPolicyError> {
    if raw.is_empty() {
        return Err(PathPolicyError::EmptyPath);
    }
    if raw.contains('\0') {
        return Err(PathPolicyError::NullByte);
    }
    let path = Path::new(raw);
    if path.is_absolute() {
        return Err(PathPolicyError::AbsolutePath(raw.to_string()));
    }

    let mut clean = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::ParentDir => return Err(PathPolicyError::PathTraversal(raw.to_string())),
            Component::RootDir | Component::Prefix(_) => {
                return Err(PathPolicyError::AbsolutePath(raw.to_string()))
            }
        }
    }

    if clean.as_os_str().is_empty() {
        return Err(PathPolicyError::EmptyPath);
    }
    Ok(clean)
}

fn normalize_slashes(path: &Path) -> String {
    let segs: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().to_string()),
            _ => None,
        })
        .collect();
    segs.join("/")
}

fn matches_extra_pattern(normalized_path: &str, raw_pattern: &str) -> bool {
    let pat = raw_pattern.trim().trim_start_matches("./");
    if pat.is_empty() {
        return false;
    }

    // Directory prefix pattern like "target/" or "build/"
    if let Some(dir_pat) = pat.strip_suffix('/') {
        return normalized_path == dir_pat
            || normalized_path.starts_with(&format!("{}/", dir_pat))
            || normalized_path
                .split('/')
                .any(|seg| glob_match(dir_pat, seg));
    }

    // If pattern contains '/', match against full normalized path.
    if pat.contains('/') {
        return glob_match(pat, normalized_path);
    }

    // Otherwise match against either the full path or any single path component.
    glob_match(pat, normalized_path)
        || normalized_path.split('/').any(|seg| glob_match(pat, seg))
}

/// Simple wildcard glob matcher supporting `*` and `?`.
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(s) = star_idx {
            pi = s + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }

    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mandatory_exclusions_block_secrets_hooks_and_node_modules() {
        let blocked = [
            ".env",
            ".env.local",
            ".env.production",
            "apps/web/.env",
            "apps/web/.ENV.Staging",
            ".git/hooks",
            ".git/hooks/pre-commit",
            ".git/hooks/post-checkout",
            "subrepo/.git/hooks/pre-push",
            "certs/server.pem",
            "TLS.PEM",
            "private.key",
            "config/signing.key",
            "id_rsa",
            "id_rsa.pub",
            "ssh/id_rsa_deploy",
            "node_modules",
            "node_modules/lodash/index.js",
            "packages/ui/node_modules/react/index.js",
        ];

        for path in blocked {
            assert!(
                is_mandatorily_excluded(Path::new(path)),
                "expected '{}' to be mandatorily excluded",
                path
            );
        }
    }

    #[test]
    fn mandatory_exclusions_allow_normal_source_and_safe_git_files() {
        let allowed = [
            "src/main.rs",
            "Cargo.toml",
            "package.json",
            ".envrc.example", // not `.env` or `.env.*`
            "env_config.rs",
            "docs/key_management.md",
            ".git/HEAD",
            ".git/config",
            ".git/objects/ab/cdef",
            "scripts/hooks/lint.sh",
            "README.md",
        ];

        for path in allowed {
            assert!(
                !is_mandatorily_excluded(Path::new(path)),
                "expected '{}' to be allowed",
                path
            );
        }
    }

    #[test]
    fn extra_exclude_patterns_work_alongside_mandatory_rules() {
        let filter = ExclusionFilter::new(vec![
            "target/".to_string(),
            "*.log".to_string(),
            "dist/*.map".to_string(),
        ]);

        assert!(filter.is_excluded(Path::new("target/debug/app")));
        assert!(filter.is_excluded(Path::new("crates/a/target/release/bin")));
        assert!(filter.is_excluded(Path::new("server.log")));
        assert!(filter.is_excluded(Path::new("logs/error.log")));
        assert!(filter.is_excluded(Path::new("dist/app.js.map")));
        assert!(filter.is_excluded(Path::new(".env")));

        assert!(!filter.is_excluded(Path::new("dist/app.js")));
        assert!(!filter.is_excluded(Path::new("src/lib.rs")));
    }

    #[test]
    fn workspace_rel_path_sanitization_blocks_escapes() {
        assert_eq!(
            sanitize_workspace_rel_path("src/main.rs").unwrap(),
            PathBuf::from("src/main.rs")
        );
        assert_eq!(
            sanitize_workspace_rel_path("./src/./lib.rs").unwrap(),
            PathBuf::from("src/lib.rs")
        );
        assert!(matches!(
            sanitize_workspace_rel_path(""),
            Err(PathPolicyError::EmptyPath)
        ));
        assert!(matches!(
            sanitize_workspace_rel_path("/etc/passwd"),
            Err(PathPolicyError::AbsolutePath(_))
        ));
        assert!(matches!(
            sanitize_workspace_rel_path("../secret.txt"),
            Err(PathPolicyError::PathTraversal(_))
        ));
        assert!(matches!(
            sanitize_workspace_rel_path("a/../../etc/shadow"),
            Err(PathPolicyError::PathTraversal(_))
        ));
    }
}
