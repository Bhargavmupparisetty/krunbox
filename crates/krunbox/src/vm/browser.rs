//! Headless browser driver executing inside the microVM (Headless Chromium when installed,
//! with instant `http-dom` fallback over the host DoH+LAN-blocking proxy).

use anyhow::{bail, Context, Result};
use krunbox_proto::exclude::{is_mandatorily_excluded, sanitize_workspace_rel_path};
use serde::{Deserialize, Serialize};

use crate::vm::client::GuestClient;

/// Clickable hyperlink extracted from a web page inside the microVM.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BrowserLink {
    pub index: usize,
    pub text: String,
    pub url: String,
}

/// Structured output returned by `sandbox_browse`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowseResult {
    pub action: String,
    pub url: String,
    pub final_url: String,
    pub engine: String,
    pub status_code: u16,
    pub title: String,
    pub text: String,
    pub links: Vec<BrowserLink>,
    pub saved_text: Option<String>,
    pub saved_screenshot: Option<String>,
    pub duration_ms: u64,
}

/// Validate a target URL for browsing (must be `http://` or `https://`).
pub fn validate_browse_url(url: &str) -> Result<()> {
    let lower = url.to_ascii_lowercase();
    if !lower.starts_with("http://") && !lower.starts_with("https://") {
        bail!("browser URL must start with http:// or https:// (got '{}')", url);
    }
    Ok(())
}

fn validate_optional_workspace_path(raw: Option<&str>) -> Result<Option<String>> {
    let Some(p) = raw.filter(|s| !s.trim().is_empty()) else {
        return Ok(None);
    };
    let clean = sanitize_workspace_rel_path(p)
        .map_err(|e| anyhow::anyhow!("invalid workspace path '{}': {}", p, e))?;
    if is_mandatorily_excluded(&clean) {
        bail!("refusing to write browser output to protected path '{}'", p);
    }
    Ok(Some(clean.to_string_lossy().into_owned()))
}

/// Open a URL inside the microVM using Headless Chromium (if installed) or the built-in
/// HTTP+DOM engine, extracting title, visible text, and clickable links, and optionally
/// saving text or a PNG screenshot into `/workspace`.
pub async fn browse_open(
    client: &mut GuestClient,
    action: &str,
    url: &str,
    save_text_to: Option<&str>,
    save_screenshot_to: Option<&str>,
    timeout_secs: u64,
) -> Result<BrowseResult> {
    validate_browse_url(url)?;
    let save_text = validate_optional_workspace_path(save_text_to)?;
    let save_shot = validate_optional_workspace_path(save_screenshot_to)?;

    let cfg_json = serde_json::to_string(&serde_json::json!({
        "url": url,
        "save_text": save_text,
        "save_screenshot": save_shot,
        "timeout": timeout_secs.clamp(5, 120),
    }))?;

    // Pass configuration safely via base64 so arbitrary URLs/quotes never break shell quoting.
    let cfg_b64 = base64_encode(cfg_json.as_bytes());
    let script = format!(
        r##"python3 - <<'KRUNBOX_BROWSE_EOF'
import base64, json, os, shutil, subprocess, time, urllib.parse, urllib.request
from html.parser import HTMLParser

cfg = json.loads(base64.b64decode("{cfg_b64}").decode("utf-8"))
url = cfg["url"]
save_text = cfg.get("save_text")
save_shot = cfg.get("save_screenshot")
timeout = int(cfg.get("timeout", 30))
t0 = time.monotonic()

class DomParser(HTMLParser):
    def __init__(self, base_url):
        super().__init__()
        self.base_url = base_url
        self.skip_depth = 0
        self.in_title = False
        self.title_parts = []
        self.chunks = []
        self.in_link = False
        self.link_href = None
        self.link_text = []
        self.links = []
        self.seen_urls = set()

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag in ("script", "style", "noscript", "svg"):
            self.skip_depth += 1
        elif tag == "title":
            self.in_title = True
        elif tag == "a":
            attr_map = dict(attrs)
            href = attr_map.get("href")
            if href and not href.startswith(("#", "javascript:", "mailto:")):
                self.in_link = True
                self.link_href = urllib.parse.urljoin(self.base_url, href)
                self.link_text = []

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag in ("script", "style", "noscript", "svg") and self.skip_depth > 0:
            self.skip_depth -= 1
        elif tag == "title":
            self.in_title = False
        elif tag == "a" and self.in_link:
            text = " ".join("".join(self.link_text).split())
            if self.link_href and self.link_href not in self.seen_urls and len(self.links) < 25:
                self.seen_urls.add(self.link_href)
                self.links.append({{
                    "index": len(self.links) + 1,
                    "text": (text or self.link_href)[:80],
                    "url": self.link_href,
                }})
            self.in_link = False
            self.link_href = None
            self.link_text = []

    def handle_data(self, data):
        if self.in_title:
            self.title_parts.append(data)
        if self.skip_depth == 0:
            cleaned = " ".join(data.split())
            if cleaned:
                self.chunks.append(cleaned)
                if self.in_link:
                    self.link_text.append(cleaned + " ")

chromium = shutil.which("chromium") or shutil.which("chromium-browser")
engine = "http-dom"
html = ""
status_code = 200
final_url = url
saved_shot_rel = None

if chromium:
    engine = "chromium-headless"
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY")
    base_cmd = [
        chromium,
        "--headless=new",
        "--no-sandbox",
        "--disable-gpu",
        "--disable-dev-shm-usage",
        "--disable-software-rasterizer",
        "--virtual-time-budget=4000",
    ]
    if proxy:
        base_cmd.append(f"--proxy-server={{proxy}}")
    dom_res = subprocess.run(
        base_cmd + ["--dump-dom", url],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if dom_res.returncode == 0 and dom_res.stdout.strip():
        html = dom_res.stdout
    else:
        engine = "http-dom"
    if save_shot and engine == "chromium-headless":
        shot_abs = os.path.join("/workspace", save_shot)
        os.makedirs(os.path.dirname(shot_abs), exist_ok=True)
        shot_res = subprocess.run(
            base_cmd + [f"--screenshot={{shot_abs}}", "--window-size=1280,800", url],
            capture_output=True,
            timeout=timeout,
        )
        if shot_res.returncode == 0 and os.path.isfile(shot_abs):
            saved_shot_rel = save_shot

if not html:
    req = urllib.request.Request(url, headers={{"User-Agent": "krunbox-browser/0.1 (MicroVM Headless)"}})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        status_code = getattr(resp, "status", 200) or 200
        final_url = resp.geturl() or url
        raw = resp.read(2 * 1024 * 1024)
        html = raw.decode("utf-8", errors="replace")

parser = DomParser(final_url)
parser.feed(html)
title = " ".join("".join(parser.title_parts).split()) or final_url
text = "\n".join(parser.chunks)
if len(text) > 16384:
    text = text[:16384] + "\n... [truncated]"

saved_text_rel = None
if save_text:
    text_abs = os.path.join("/workspace", save_text)
    os.makedirs(os.path.dirname(text_abs), exist_ok=True)
    with open(text_abs, "w", encoding="utf-8") as f:
        f.write(text + "\n")
    saved_text_rel = save_text

elapsed_ms = int((time.monotonic() - t0) * 1000)
print(json.dumps({{
    "url": url,
    "final_url": final_url,
    "engine": engine,
    "status_code": status_code,
    "title": title,
    "text": text,
    "links": parser.links,
    "saved_text": saved_text_rel,
    "saved_screenshot": saved_shot_rel,
    "duration_ms": elapsed_ms,
}}))
KRUNBOX_BROWSE_EOF"##,
        cfg_b64 = cfg_b64
    );

    let res = client.exec(&script, timeout_secs.clamp(5, 120)).await?;
    if res.exit_code != 0 {
        bail!(
            "headless browser failed (exit {}): {}",
            res.exit_code,
            res.stderr.trim()
        );
    }

    let raw: serde_json::Value = serde_json::from_str(res.stdout.trim()).with_context(|| {
        format!(
            "failed to parse browser output JSON (stdout='{}', stderr='{}')",
            res.stdout.trim(),
            res.stderr.trim()
        )
    })?;

    let links: Vec<BrowserLink> = serde_json::from_value(
        raw.get("links").cloned().unwrap_or_else(|| serde_json::json!([])),
    )
    .unwrap_or_default();

    Ok(BrowseResult {
        action: action.to_string(),
        url: raw["url"].as_str().unwrap_or(url).to_string(),
        final_url: raw["final_url"].as_str().unwrap_or(url).to_string(),
        engine: raw["engine"].as_str().unwrap_or("http-dom").to_string(),
        status_code: raw["status_code"].as_u64().unwrap_or(200) as u16,
        title: raw["title"].as_str().unwrap_or("").to_string(),
        text: raw["text"].as_str().unwrap_or("").to_string(),
        links,
        saved_text: raw["saved_text"].as_str().map(|s| s.to_string()),
        saved_screenshot: raw["saved_screenshot"].as_str().map(|s| s.to_string()),
        duration_ms: raw["duration_ms"].as_u64().unwrap_or(res.duration_ms),
    })
}

/// Install full Headless Chromium inside the microVM via Alpine `apk`.
pub async fn install_chromium(client: &mut GuestClient) -> Result<String> {
    let res = client
        .exec(
            "apk add --no-cache chromium nss freetype harfbuzz ca-certificates ttf-freefont && chromium --version",
            240,
        )
        .await?;
    if res.exit_code != 0 {
        bail!(
            "failed to install chromium inside microVM (exit {}): {}",
            res.exit_code,
            res.stderr.trim()
        );
    }
    Ok(res.stdout.trim().to_string())
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_validation_requires_http_or_https() {
        assert!(validate_browse_url("https://example.com").is_ok());
        assert!(validate_browse_url("http://example.com/docs").is_ok());
        assert!(validate_browse_url("file:///etc/passwd").is_err());
        assert!(validate_browse_url("javascript:alert(1)").is_err());
    }

    #[test]
    fn base64_encoder_matches_standard_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"hello world"), "aGVsbG8gd29ybGQ=");
    }
}
