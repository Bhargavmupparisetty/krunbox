//! Host-side DNS resolver service over `virtio-vsock` (port 5001).
//!
//! The guest's `127.0.0.1:53` UDP forwarder sends raw RFC 1035 DNS queries over a
//! 2-byte length-prefixed UNIX socket bridged by `libkrun` (`listen = false`).
//!
//! Resolution order:
//! 1. In-memory TTL cache (60s) for instant repeat lookups.
//! 2. Host OS resolver (`tokio::net::lookup_host`, 1.5s timeout).
//! 3. DNS-over-HTTPS (`https://1.1.1.1/dns-query` / `https://8.8.8.8/dns-query` over TCP 443)
//!    so the microVM retains full internet DNS even on Wi-Fi/ISP networks that block port 53.
//!
//! Security: ALL resolved IPs are filtered against loopback, RFC1918 (`10/8`, `172.16/12`,
//! `192.168/16`), link-local (`169.254/16`), and ULA ranges to prevent LAN access & DNS rebinding.

use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_AAAA: u16 = 28;
const DNS_CLASS_IN: u16 = 1;
const MAX_DNS_PACKET: usize = 4096;
const CACHE_TTL: Duration = Duration::from_secs(60);

struct DnsCacheEntry {
    v4s: Vec<Ipv4Addr>,
    v6s: Vec<Ipv6Addr>,
    rcode: u8,
    expires: Instant,
}

struct SharedResolver {
    http: reqwest::Client,
    cache: Mutex<HashMap<(String, u16), DnsCacheEntry>>,
    host_dns_backoff_until: Mutex<Option<Instant>>,
}

impl SharedResolver {
    fn new() -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .user_agent("krunbox-dns/0.1")
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            http,
            cache: Mutex::new(HashMap::new()),
            host_dns_backoff_until: Mutex::new(None),
        }
    }

    async fn resolve_with_fallback(&self, domain: &str, qtype: u16) -> Option<Vec<IpAddr>> {
        let skip_host = {
            let guard = self.host_dns_backoff_until.lock().await;
            guard.map(|until| Instant::now() < until).unwrap_or(false)
        };
        if !skip_host {
            if let Some(ips) = resolve_via_host_os(domain).await {
                if !ips.is_empty() {
                    return Some(ips);
                }
            }
            // Host port-53 DNS failed/timed out; use DoH directly for 60s so lookups take <50ms.
            *self.host_dns_backoff_until.lock().await = Some(Instant::now() + Duration::from_secs(60));
        }
        resolve_via_doh(&self.http, domain, qtype).await
    }
}

/// Running background host DNS forwarder bound to a UNIX socket for a microVM session.
pub struct HostDnsServer {
    socket_path: PathBuf,
    task: JoinHandle<()>,
}

impl HostDnsServer {
    pub fn start(socket_path: PathBuf) -> Result<Self> {
        if socket_path.exists() {
            let _ = fs::remove_file(&socket_path);
        }
        if let Some(parent) = socket_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let listener = UnixListener::bind(&socket_path).with_context(|| {
            format!(
                "failed to bind host DNS vsock socket {}",
                socket_path.display()
            )
        })?;

        let resolver = Arc::new(SharedResolver::new());
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let res = Arc::clone(&resolver);
                tokio::spawn(async move {
                    let _ = handle_dns_connection(stream, res).await;
                });
            }
        });

        Ok(Self { socket_path, task })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn stop(&mut self) {
        self.task.abort();
        let _ = fs::remove_file(&self.socket_path);
    }
}

impl Drop for HostDnsServer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Host-side HTTP/HTTPS CONNECT proxy bound to `127.0.0.1:<ephemeral>` for a microVM session.
///
/// Gives `apk`, `pip`, `npm`, `cargo`, `git`, `curl`, `python3`, `node`, and headless Chromium
/// universal internet access (using Host OS DNS + DoH fallback) while strictly enforcing
/// Security Rule #4 (blocking RFC1918, loopback, and cloud metadata `169.254.169.254`).
pub struct HostHttpProxy {
    port: u16,
    task: JoinHandle<()>,
}

impl HostHttpProxy {
    pub async fn start() -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .context("failed to bind host HTTP proxy on 127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let resolver = Arc::new(SharedResolver::new());

        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let res = Arc::clone(&resolver);
                tokio::spawn(async move {
                    let _ = handle_http_proxy_conn(stream, res).await;
                });
            }
        });

        Ok(Self { port, task })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn stop(&mut self) {
        self.task.abort();
    }
}

impl Drop for HostHttpProxy {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn handle_http_proxy_conn(
    stream: TcpStream,
    resolver: Arc<SharedResolver>,
) -> Result<()> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).await? == 0 {
        return Ok(());
    }
    let trimmed = request_line.trim_end_matches(['\r', '\n']);
    let mut parts = trimmed.split_whitespace();
    let Some(method) = parts.next() else {
        return Ok(());
    };
    let Some(target) = parts.next() else {
        return Ok(());
    };
    let version = parts.next().unwrap_or("HTTP/1.1");

    // Read remaining request headers.
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        headers.push(line);
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = split_host_port(target, 443) else {
            let _ = reader
                .get_mut()
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Ok(());
        };
        let ip = match resolve_public_target_ip(&host, &resolver).await {
            Ok(ip) => ip,
            Err(TargetResolveError::BlockedLan) => {
                let _ = reader
                    .get_mut()
                    .write_all(
                        b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 42\r\n\r\nBlocked by krunbox LAN isolation policy.\r\n",
                    )
                    .await;
                return Ok(());
            }
            Err(TargetResolveError::DnsFailed) => {
                let _ = reader
                    .get_mut()
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return Ok(());
            }
        };

        let mut upstream = match tokio::time::timeout(
            Duration::from_secs(10),
            TcpStream::connect((ip, port)),
        )
        .await
        {
            Ok(Ok(s)) => s,
            _ => {
                let _ = reader
                    .get_mut()
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return Ok(());
            }
        };

        let mut client = reader.into_inner();
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    } else {
        // Plain HTTP proxy request (e.g., `GET http://example.com/path HTTP/1.1`).
        let Some((host, port, origin_path)) = parse_http_proxy_url(target) else {
            let _ = reader
                .get_mut()
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Ok(());
        };
        let ip = match resolve_public_target_ip(&host, &resolver).await {
            Ok(ip) => ip,
            Err(TargetResolveError::BlockedLan) => {
                let _ = reader
                    .get_mut()
                    .write_all(
                        b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 42\r\n\r\nBlocked by krunbox LAN isolation policy.\r\n",
                    )
                    .await;
                return Ok(());
            }
            Err(TargetResolveError::DnsFailed) => {
                let _ = reader
                    .get_mut()
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return Ok(());
            }
        };

        let mut upstream = match tokio::time::timeout(
            Duration::from_secs(10),
            TcpStream::connect((ip, port)),
        )
        .await
        {
            Ok(Ok(s)) => s,
            _ => {
                let _ = reader
                    .get_mut()
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return Ok(());
            }
        };

        // Forward origin-form request + filtered headers (strip Proxy-Connection).
        let mut req_buf = format!("{} {} {}\r\n", method, origin_path, version);
        for h in &headers {
            if !h.to_ascii_lowercase().starts_with("proxy-connection:") {
                req_buf.push_str(h);
            }
        }
        req_buf.push_str("\r\n");
        upstream.write_all(req_buf.as_bytes()).await?;
        // Flush any already-buffered request body bytes from BufReader.
        let buffered = reader.buffer().to_vec();
        if !buffered.is_empty() {
            upstream.write_all(&buffered).await?;
        }
        let mut client = reader.into_inner();
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    }

    Ok(())
}

enum TargetResolveError {
    BlockedLan,
    DnsFailed,
}

async fn resolve_public_target_ip(
    host: &str,
    resolver: &SharedResolver,
) -> std::result::Result<IpAddr, TargetResolveError> {
    let clean_host = host.trim_matches(['[', ']']);
    if let Ok(literal) = clean_host.parse::<IpAddr>() {
        return if is_allowed_public_ip(literal) {
            Ok(literal)
        } else {
            Err(TargetResolveError::BlockedLan)
        };
    }

    let lower = clean_host.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".local") || lower.ends_with(".internal") {
        return Err(TargetResolveError::BlockedLan);
    }

    // Check cache first
    {
        let cache = resolver.cache.lock().await;
        if let Some(entry) = cache.get(&(lower.clone(), DNS_TYPE_A)) {
            if Instant::now() < entry.expires {
                if entry.rcode == 5 {
                    return Err(TargetResolveError::BlockedLan);
                }
                if let Some(ip) = entry.v4s.first() {
                    return Ok(IpAddr::V4(*ip));
                }
            }
        }
    }

    let ips = resolver
        .resolve_with_fallback(&lower, DNS_TYPE_A)
        .await
        .ok_or(TargetResolveError::DnsFailed)?;

    let mut had_any = false;
    let mut allowed_v4 = Vec::new();
    let mut allowed_any = None;

    for ip in ips {
        had_any = true;
        if is_allowed_public_ip(ip) {
            if let IpAddr::V4(v4) = ip {
                allowed_v4.push(v4);
            }
            if allowed_any.is_none() {
                allowed_any = Some(ip);
            }
        }
    }

    if let Some(ip) = allowed_v4.first().copied().map(IpAddr::V4).or(allowed_any) {
        let mut cache = resolver.cache.lock().await;
        cache.insert(
            (lower, DNS_TYPE_A),
            DnsCacheEntry {
                v4s: allowed_v4,
                v6s: vec![],
                rcode: 0,
                expires: Instant::now() + CACHE_TTL,
            },
        );
        Ok(ip)
    } else if had_any {
        Err(TargetResolveError::BlockedLan)
    } else {
        Err(TargetResolveError::DnsFailed)
    }
}

fn split_host_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port);
        return Some((host.to_string(), port));
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        let port = port_str.parse::<u16>().ok()?;
        Some((host.to_string(), port))
    } else if !authority.is_empty() {
        Some((authority.to_string(), default_port))
    } else {
        None
    }
}

fn parse_http_proxy_url(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = split_host_port(authority, 80)?;
    Some((host, port, path.to_string()))
}

async fn handle_dns_connection(
    mut stream: UnixStream,
    resolver: Arc<SharedResolver>,
) -> Result<()> {
    loop {
        let mut len_buf = [0u8; 2];
        if stream.read_exact(&mut len_buf).await.is_err() {
            break;
        }
        let len = u16::from_be_bytes(len_buf) as usize;
        if !(12..=MAX_DNS_PACKET).contains(&len) {
            break;
        }
        let mut query = vec![0u8; len];
        if stream.read_exact(&mut query).await.is_err() {
            break;
        }

        let response = resolve_dns_wire_query(&query, &resolver).await;
        let resp_len = (response.len().min(u16::MAX as usize)) as u16;
        if stream.write_all(&resp_len.to_be_bytes()).await.is_err() {
            break;
        }
        if stream.write_all(&response[..resp_len as usize]).await.is_err() {
            break;
        }
        if stream.flush().await.is_err() {
            break;
        }
    }
    Ok(())
}

async fn resolve_dns_wire_query(query: &[u8], resolver: &SharedResolver) -> Vec<u8> {
    let Some(parsed) = parse_dns_question(query) else {
        return build_error_response(query, 1); // FORMERR
    };

    if parsed.qclass != DNS_CLASS_IN {
        return build_dns_response(&parsed, 0, &[], &[]);
    }
    if parsed.qtype != DNS_TYPE_A && parsed.qtype != DNS_TYPE_AAAA {
        return build_dns_response(&parsed, 0, &[], &[]);
    }

    let lower = parsed.qname.to_ascii_lowercase();
    if lower == "localhost" || lower == "localhost.localdomain" {
        let v4 = if parsed.qtype == DNS_TYPE_A {
            vec![Ipv4Addr::LOCALHOST]
        } else {
            vec![]
        };
        let v6 = if parsed.qtype == DNS_TYPE_AAAA {
            vec![Ipv6Addr::LOCALHOST]
        } else {
            vec![]
        };
        return build_dns_response(&parsed, 0, &v4, &v6);
    }

    // 1. Check in-memory cache
    let cache_key = (lower.clone(), parsed.qtype);
    {
        let cache = resolver.cache.lock().await;
        if let Some(entry) = cache.get(&cache_key) {
            if Instant::now() < entry.expires {
                return build_dns_response(&parsed, entry.rcode, &entry.v4s, &entry.v6s);
            }
        }
    }

    // 2. Try host OS resolver first (with backoff), then fall back to DoH (TCP 443)
    let resolved_ips = resolver.resolve_with_fallback(&lower, parsed.qtype).await;

    let (rcode, v4s, v6s) = match resolved_ips {
        Some(ips) => {
            let mut v4s = Vec::new();
            let mut v6s = Vec::new();
            let mut had_any = false;
            let mut all_blocked = true;

            for ip in ips {
                had_any = true;
                if !is_allowed_public_ip(ip) {
                    continue;
                }
                all_blocked = false;
                match ip {
                    IpAddr::V4(v4) if parsed.qtype == DNS_TYPE_A && !v4s.contains(&v4) => {
                        v4s.push(v4);
                    }
                    IpAddr::V6(v6) if parsed.qtype == DNS_TYPE_AAAA && !v6s.contains(&v6) => {
                        v6s.push(v6);
                    }
                    _ => {}
                }
            }

            if had_any && all_blocked {
                (5u8, vec![], vec![]) // REFUSED (LAN / metadata IP blocked)
            } else {
                (0u8, v4s, v6s)
            }
        }
        None => (3u8, vec![], vec![]), // NXDOMAIN
    };

    if rcode == 0 || rcode == 5 {
        let mut cache = resolver.cache.lock().await;
        cache.insert(
            cache_key,
            DnsCacheEntry {
                v4s: v4s.clone(),
                v6s: v6s.clone(),
                rcode,
                expires: Instant::now() + CACHE_TTL,
            },
        );
    }

    build_dns_response(&parsed, rcode, &v4s, &v6s)
}

async fn resolve_via_host_os(domain: &str) -> Option<Vec<IpAddr>> {
    let fut = tokio::net::lookup_host((domain, 0));
    match tokio::time::timeout(Duration::from_millis(1200), fut).await {
        Ok(Ok(addrs)) => Some(addrs.map(|sa| sa.ip()).collect()),
        _ => None,
    }
}

/// Resolve a domain via Cloudflare / Google DNS-over-HTTPS JSON API (direct IP HTTPS on port 443,
/// requiring zero port-53 DNS on the host).
async fn resolve_via_doh(
    client: &reqwest::Client,
    domain: &str,
    qtype: u16,
) -> Option<Vec<IpAddr>> {
    let type_str = if qtype == DNS_TYPE_AAAA { "AAAA" } else { "A" };
    let endpoints = [
        format!("https://1.1.1.1/dns-query?name={}&type={}", domain, type_str),
        format!("https://8.8.8.8/resolve?name={}&type={}", domain, type_str),
    ];

    for url in &endpoints {
        let Ok(resp) = client
            .get(url)
            .header("Accept", "application/dns-json")
            .send()
            .await
        else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Ok(body) = resp.text().await else {
            continue;
        };
        let Ok(json) = serde_json::from_str::<serde_json::Value>(&body) else {
            continue;
        };
        let status = json.get("Status").and_then(|v| v.as_u64()).unwrap_or(2);
        if status == 3 {
            return None; // Authoritative NXDOMAIN
        }
        if status != 0 {
            continue;
        }
        let mut ips = Vec::new();
        if let Some(answers) = json.get("Answer").and_then(|v| v.as_array()) {
            for ans in answers {
                let ans_type = ans.get("type").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
                if ans_type != qtype {
                    continue;
                }
                if let Some(data) = ans.get("data").and_then(|v| v.as_str()) {
                    if let Ok(ip) = data.parse::<IpAddr>() {
                        ips.push(ip);
                    }
                }
            }
        }
        return Some(ips);
    }
    None
}

/// Returns `false` for loopback, RFC1918 (`10/8`, `172.16/12`, `192.168/16`),
/// link-local (`169.254/16`, `fe80::/10`), CGNAT, and ULA (`fc00::/7`) addresses.
pub fn is_allowed_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            !(v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || a == 10
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || (a == 169 && b == 254)
                || (a == 100 && (64..=127).contains(&b)))
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            !(v6.is_loopback() || v6.is_unspecified() || is_ula || is_link_local)
        }
    }
}

struct ParsedQuestion<'a> {
    txid: [u8; 2],
    rd_bit: u8,
    raw_question: &'a [u8],
    qname: String,
    qtype: u16,
    qclass: u16,
}

fn parse_dns_question(pkt: &[u8]) -> Option<ParsedQuestion<'_>> {
    if pkt.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount < 1 {
        return None;
    }
    let txid = [pkt[0], pkt[1]];
    let rd_bit = pkt[2] & 0x01;

    let mut pos = 12usize;
    let mut labels = Vec::new();
    loop {
        if pos >= pkt.len() {
            return None;
        }
        let label_len = pkt[pos] as usize;
        pos += 1;
        if label_len == 0 {
            break;
        }
        if label_len > 63 || pos + label_len > pkt.len() {
            return None;
        }
        let label = std::str::from_utf8(&pkt[pos..pos + label_len]).ok()?;
        labels.push(label.to_string());
        pos += label_len;
    }

    if pos + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    let qclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
    let raw_question = &pkt[12..pos + 4];

    Some(ParsedQuestion {
        txid,
        rd_bit,
        raw_question,
        qname: labels.join("."),
        qtype,
        qclass,
    })
}

fn build_dns_response(
    q: &ParsedQuestion<'_>,
    rcode: u8,
    v4s: &[Ipv4Addr],
    v6s: &[Ipv6Addr],
) -> Vec<u8> {
    let ancount = (v4s.len() + v6s.len()).min(16) as u16;
    let mut resp = Vec::with_capacity(64 + (ancount as usize) * 28);

    resp.extend_from_slice(&q.txid);
    resp.push(0x80 | q.rd_bit);
    resp.push(0x80 | (rcode & 0x0f));
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&ancount.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());

    resp.extend_from_slice(q.raw_question);

    for ip in v4s.iter().take(16) {
        resp.extend_from_slice(&[0xc0, 0x0c]);
        resp.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        resp.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        resp.extend_from_slice(&60u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&ip.octets());
    }

    for ip in v6s.iter().take(16usize.saturating_sub(v4s.len())) {
        resp.extend_from_slice(&[0xc0, 0x0c]);
        resp.extend_from_slice(&DNS_TYPE_AAAA.to_be_bytes());
        resp.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        resp.extend_from_slice(&60u32.to_be_bytes());
        resp.extend_from_slice(&16u16.to_be_bytes());
        resp.extend_from_slice(&ip.octets());
    }

    resp
}

fn build_error_response(query: &[u8], rcode: u8) -> Vec<u8> {
    let txid = if query.len() >= 2 {
        [query[0], query[1]]
    } else {
        [0, 0]
    };
    let mut resp = Vec::with_capacity(12);
    resp.extend_from_slice(&txid);
    resp.push(0x80);
    resp.push(0x80 | (rcode & 0x0f));
    resp.extend_from_slice(&[0u8; 8]);
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_query(domain: &str, qtype: u16) -> Vec<u8> {
        let mut pkt = vec![
            0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in domain.split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        pkt
    }

    #[test]
    fn parses_dns_question_and_builds_valid_a_response() {
        let q = sample_query("example.com", DNS_TYPE_A);
        let parsed = parse_dns_question(&q).unwrap();
        assert_eq!(parsed.qname, "example.com");
        assert_eq!(parsed.qtype, DNS_TYPE_A);

        let resp = build_dns_response(&parsed, 0, &[Ipv4Addr::new(93, 184, 215, 14)], &[]);
        assert_eq!(&resp[0..2], &[0xab, 0xcd]);
        assert_eq!(resp[3] & 0x0f, 0);
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1);
        assert_eq!(&resp[resp.len() - 4..], &[93, 184, 215, 14]);
    }

    #[test]
    fn public_ip_filter_blocks_rfc1918_loopback_and_link_local() {
        assert!(!is_allowed_public_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(!is_allowed_public_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))));
        assert!(!is_allowed_public_ip(IpAddr::V4(Ipv4Addr::new(172, 16, 1, 1))));
        assert!(!is_allowed_public_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(!is_allowed_public_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
        assert!(is_allowed_public_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 215, 14))));
        assert!(is_allowed_public_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
    }
}
