use axum::http::StatusCode;
use futures_util::StreamExt;
use reqwest::{Client, Method, Response, header::HeaderMap, redirect::Policy};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::RwLock,
    time::Duration,
};
use url::Url;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AllowlistEntry {
    Ip(IpAddr),
    Cidr { network: IpAddr, prefix: u8 },
    Host(String),
}

static PRIVATE_HOST_ALLOWLIST: RwLock<Vec<AllowlistEntry>> = RwLock::new(Vec::new());

/// Parses a single allowlist entry: exact IP, CIDR prefix (min `/8` IPv4 or
/// `/16` IPv6 so `0.0.0.0/0` can never disable SSRF protection), or hostname.
pub fn parse_allowlist_entry(raw: &str) -> Option<AllowlistEntry> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let ip = ip_part
            .trim()
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .ok()?;
        let prefix = prefix_part.trim().parse::<u8>().ok()?;
        let valid = match ip {
            IpAddr::V4(_) => (8..=32).contains(&prefix),
            IpAddr::V6(_) => (16..=128).contains(&prefix),
        };
        if !valid {
            return None;
        }
        return Some(AllowlistEntry::Cidr {
            network: ip,
            prefix,
        });
    }
    let bare = trimmed.trim_matches(['[', ']']);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Some(AllowlistEntry::Ip(ip));
    }
    if bare.eq_ignore_ascii_case("localhost") || bare.to_ascii_lowercase().ends_with(".localhost") {
        return None;
    }
    Some(AllowlistEntry::Host(bare.to_ascii_lowercase()))
}

/// Replaces the runtime allowlist from a comma/whitespace-separated string.
pub fn set_private_host_allowlist(raw: &str) {
    let parsed: Vec<AllowlistEntry> = raw
        .split([',', ';', '\n', '\r'])
        .filter_map(parse_allowlist_entry)
        .collect();
    if let Ok(mut guard) = PRIVATE_HOST_ALLOWLIST.write() {
        *guard = parsed;
    }
}

fn is_never_allowable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4 == Ipv4Addr::new(169, 254, 169, 254)
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.octets()[0] == 0
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_never_allowable_ip(IpAddr::V4(mapped));
            }
            v6 == Ipv6Addr::UNSPECIFIED || v6.is_multicast()
        }
    }
}

fn cidr_matches(network: IpAddr, prefix: u8, ip: IpAddr) -> bool {
    match (network, ip) {
        (IpAddr::V4(net), IpAddr::V4(addr)) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            (u32::from(net) & mask) == (u32::from(addr) & mask)
        }
        (IpAddr::V6(net), IpAddr::V6(addr)) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            (u128::from(net) & mask) == (u128::from(addr) & mask)
        }
        _ => false,
    }
}

fn is_allowlisted(host: &str, ip: IpAddr) -> bool {
    if is_never_allowable_ip(ip) {
        return false;
    }
    let lower_host = host.trim_end_matches('.').to_ascii_lowercase();
    let Ok(guard) = PRIVATE_HOST_ALLOWLIST.read() else {
        return false;
    };
    guard.iter().any(|entry| match entry {
        AllowlistEntry::Ip(allowed) => *allowed == ip,
        AllowlistEntry::Cidr { network, prefix } => cidr_matches(*network, *prefix, ip),
        AllowlistEntry::Host(allowed) => *allowed == lower_host,
    })
}

pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_STREAM_READ_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_MAX_REDIRECTS: usize = 5;

#[derive(Debug)]
pub struct NetSecurityError {
    pub status: StatusCode,
    pub message: String,
}

impl NetSecurityError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, message)
    }

    pub fn bad_gateway(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_GATEWAY, message)
    }

    pub fn payload_too_large(message: impl Into<String>) -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, message)
    }
}

impl std::fmt::Display for NetSecurityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for NetSecurityError {}

/// Returns `true` if `ip` belongs to a loopback, private, link-local, CGNAT,
/// documentation, benchmark, reserved, unspecified, multicast, or broadcast range.
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, ..] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                // RFC 6598 Shared Address Space (CGNAT): 100.64.0.0/10
                || (a == 100 && (64..=127).contains(&b))
                // RFC 6890 IETF Protocol Assignments: 192.0.0.0/24
                || (a == 192 && b == 0 && c == 0)
                // RFC 5737 Documentation ranges: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
                || (a == 192 && b == 0 && c == 2)
                || (a == 198 && b == 51 && c == 100)
                || (a == 203 && b == 0 && c == 113)
                // RFC 2544 Benchmarking: 198.18.0.0/15
                || (a == 198 && (b == 18 || b == 19))
                // RFC 1112 Reserved for future use: 240.0.0.0/4
                || a >= 240
                // RFC 1122 "This network": 0.0.0.0/8
                || a == 0
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_ip(IpAddr::V4(mapped));
            }
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // Unique Local Address (fc00::/7)
                || (segs[0] & 0xfe00) == 0xfc00
                // Link-Local Unicast (fe80::/10)
                || (segs[0] & 0xffc0) == 0xfe80
                // Documentation prefix (2001:db8::/32)
                || (segs[0] == 0x2001 && segs[1] == 0x0db8)
                // Discard-Only (100::/64)
                || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0)
                // Teredo (2001::/32)
                || (segs[0] == 0x2001 && segs[1] == 0)
                // 6to4 (2002::/16)
                || segs[0] == 0x2002
                // NAT64 (64:ff9b::/96 and 64:ff9b:1::/48)
                || (segs[0] == 0x0064 && segs[1] == 0xff9b && (segs[2] == 0 || segs[2] == 1))
                // Deprecated IPv4-compatible (::/96)
                || (segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0)
        }
    }
}

pub fn is_allowed_http_scheme(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https")
}

/// Formats a URL for logs without leaking query strings (signed URLs, tokens),
/// fragments or embedded credentials.
pub fn redacted_url_for_log(url: &Url) -> String {
    let mut clean = url.clone();
    clean.set_query(None);
    clean.set_fragment(None);
    let _ = clean.set_username("");
    let _ = clean.set_password(None);
    clean.to_string()
}

pub fn is_allowed_ftp_scheme(url: &Url) -> bool {
    matches!(url.scheme(), "ftp" | "ftps")
}

fn is_disallowed_hostname(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    lower == "localhost" || lower.ends_with(".localhost")
}

/// Returns the effective port for URLs whose scheme may not be known to the
/// `url` crate's `port_or_known_default` (notably `ftps`).
pub fn default_port(url: &Url) -> u16 {
    url.port_or_known_default().unwrap_or(match url.scheme() {
        "ftp" => 21,
        "ftps" => 990,
        "https" | "newss" => 443,
        _ => 80,
    })
}

/// Validates that `url` uses an allowed scheme (`http`/`https`) and resolves
/// exclusively to public, routable IP addresses (or user-allowlisted LAN/VPN
/// addresses configured via `proxyPrivateAllowlist`).
pub async fn resolve_public_addrs(url: &Url) -> Result<Vec<SocketAddr>, NetSecurityError> {
    let host = url
        .host_str()
        .ok_or_else(|| NetSecurityError::bad_request("URL is missing a host"))?;
    if is_disallowed_hostname(host) {
        return Err(NetSecurityError::forbidden("Target host is not allowed"));
    }
    let port = default_port(url);
    let bare = host.trim_matches(['[', ']']);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        if is_blocked_ip(ip) && !is_allowlisted(bare, ip) {
            return Err(NetSecurityError::forbidden("Target IP is not allowed"));
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| NetSecurityError::bad_gateway("Could not resolve target host"))?
        .collect();
    if addrs.is_empty() {
        return Err(NetSecurityError::bad_gateway(
            "Target host resolved to no addresses",
        ));
    }
    if addrs
        .iter()
        .any(|addr| is_blocked_ip(addr.ip()) && !is_allowlisted(host, addr.ip()))
    {
        return Err(NetSecurityError::forbidden(
            "Target host resolves to a disallowed IP",
        ));
    }
    Ok(addrs)
}

/// Builds a reqwest client pinned to already-validated socket addresses with
/// optional total request timeout and per-read idle timeout.
pub fn build_pinned_client_with_timeouts(
    url: &Url,
    addrs: &[SocketAddr],
    total_timeout: Option<Duration>,
    read_timeout: Option<Duration>,
) -> Result<Client, NetSecurityError> {
    let host = url
        .host_str()
        .ok_or_else(|| NetSecurityError::bad_request("URL is missing a host"))?;
    let mut builder = Client::builder()
        .redirect(Policy::none())
        .connect_timeout(DEFAULT_CONNECT_TIMEOUT);
    if let Some(timeout) = total_timeout {
        builder = builder.timeout(timeout);
    }
    if let Some(read_timeout) = read_timeout {
        builder = builder.read_timeout(read_timeout);
    }
    if host.trim_matches(['[', ']']).parse::<IpAddr>().is_err() {
        builder = builder.resolve_to_addrs(host, addrs);
    }
    builder
        .build()
        .map_err(|e| NetSecurityError::bad_gateway(format!("Failed to build HTTP client: {e}")))
}

fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

/// Fetches an HTTP/HTTPS URL while preventing SSRF, DNS rebinding, and unsafe
/// redirects. Each redirect hop is re-validated and pinned before connecting.
pub async fn safe_fetch_with_redirects(
    initial_method: Method,
    initial_url: Url,
    initial_headers: HeaderMap,
    timeout: Duration,
    max_redirects: usize,
) -> Result<(Response, Url), NetSecurityError> {
    safe_fetch_with_timeouts(
        initial_method,
        initial_url,
        initial_headers,
        Some(timeout),
        None,
        max_redirects,
    )
    .await
}

/// Streaming variant of [`safe_fetch_with_redirects`] with a connect timeout
/// and per-chunk idle `read_timeout`, without capping total stream duration.
pub async fn safe_stream_with_redirects(
    initial_method: Method,
    initial_url: Url,
    initial_headers: HeaderMap,
    read_timeout: Duration,
    max_redirects: usize,
) -> Result<(Response, Url), NetSecurityError> {
    safe_fetch_with_timeouts(
        initial_method,
        initial_url,
        initial_headers,
        None,
        Some(read_timeout),
        max_redirects,
    )
    .await
}

async fn safe_fetch_with_timeouts(
    initial_method: Method,
    initial_url: Url,
    initial_headers: HeaderMap,
    total_timeout: Option<Duration>,
    read_timeout: Option<Duration>,
    max_redirects: usize,
) -> Result<(Response, Url), NetSecurityError> {
    let mut current_url = initial_url;
    let mut current_method = initial_method;
    let mut current_headers = initial_headers;

    for hop in 0..=max_redirects {
        if !is_allowed_http_scheme(&current_url) {
            return Err(NetSecurityError::bad_request("Unsupported URL scheme"));
        }
        let addrs = resolve_public_addrs(&current_url).await?;
        let client =
            build_pinned_client_with_timeouts(&current_url, &addrs, total_timeout, read_timeout)?;
        let mut req = client.request(current_method.clone(), current_url.clone());
        for (name, value) in &current_headers {
            req = req.header(name, value);
        }

        let response = req
            .send()
            .await
            .map_err(|e| NetSecurityError::bad_gateway(format!("Upstream fetch failed: {e}")))?;

        let status = response.status();
        if status.is_redirection() {
            if hop == max_redirects {
                return Err(NetSecurityError::bad_gateway("Too many redirects"));
            }
            let Some(location) = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
            else {
                return Ok((response, current_url));
            };
            let next_url = current_url
                .join(location)
                .map_err(|_| NetSecurityError::bad_gateway("Invalid redirect URL"))?;
            if !same_origin(&current_url, &next_url) {
                current_headers.remove(reqwest::header::AUTHORIZATION);
                current_headers.remove(reqwest::header::COOKIE);
            }
            if matches!(status, StatusCode::SEE_OTHER)
                || (matches!(status, StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND)
                    && current_method == Method::POST)
            {
                current_method = Method::GET;
            }
            current_url = next_url;
            continue;
        }

        return Ok((response, current_url));
    }

    Err(NetSecurityError::bad_gateway("Too many redirects"))
}

/// Streams a response body into memory with a strict byte ceiling.
pub async fn read_body_limited(
    response: Response,
    max_bytes: usize,
) -> Result<Vec<u8>, NetSecurityError> {
    if let Some(len) = response.content_length()
        && len > max_bytes as u64
    {
        return Err(NetSecurityError::payload_too_large(
            "Upstream response exceeds maximum allowed size",
        ));
    }

    let mut out = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk
            .map_err(|e| NetSecurityError::bad_gateway(format!("Failed to read response: {e}")))?;
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(NetSecurityError::payload_too_large(
                "Upstream response exceeds maximum allowed size",
            ));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Validates an FTP/FTPS URL before passing it to curl (with `--proto`, `--`
/// and `--resolve`). Returns the validated URL together with the resolved
/// socket addresses so the caller can pin curl to them and prevent DNS
/// rebinding between validation and connection.
pub async fn validate_ftp_target(raw: &str) -> Result<(Url, Vec<SocketAddr>), NetSecurityError> {
    if raw.starts_with('-') {
        return Err(NetSecurityError::bad_request("Invalid FTP URL"));
    }
    let url = Url::parse(raw).map_err(|_| NetSecurityError::bad_request("Invalid FTP URL"))?;
    if !is_allowed_ftp_scheme(&url) {
        return Err(NetSecurityError::bad_request("Unsupported FTP URL scheme"));
    }
    let addrs = resolve_public_addrs(&url).await?;
    Ok((url, addrs))
}

/// Validates a media URL passed to ffmpeg for casting/transcoding.
/// Allows only `http`/`https` pointing to either public hosts or this server's
/// own loopback `base_url` origin (so local torrent playback still works).
///
/// Returns the validated URL and the resolved socket addresses. For external
/// URLs the caller must route FFmpeg through `PinnedHttpProxy` (constructed
/// from these addrs) so FFmpeg cannot be redirected by a second DNS lookup.
/// Same-origin local URLs return an empty address list and need no proxy.
pub async fn validate_media_input_url(
    raw: &str,
    server_base_url: &str,
) -> Result<(Url, Vec<SocketAddr>), NetSecurityError> {
    if raw.starts_with('-') {
        return Err(NetSecurityError::bad_request("Invalid media URL"));
    }
    let url = Url::parse(raw).map_err(|_| NetSecurityError::bad_request("Invalid media URL"))?;
    if !is_allowed_http_scheme(&url) {
        return Err(NetSecurityError::bad_request(
            "Only http and https media URLs are allowed",
        ));
    }
    if let Ok(base) = Url::parse(server_base_url)
        && same_origin(&url, &base)
    {
        return Ok((url, Vec::new()));
    }
    let addrs = resolve_public_addrs(&url).await?;
    Ok((url, addrs))
}

/// Parses a `SHA256SUMS` text manifest for an exact filename match.
pub fn parse_sha256sums(contents: &str, filename: &str) -> Option<String> {
    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(digest), Some(name)) = (parts.next(), parts.next()) else {
            continue;
        };
        let normalized_name = name.trim_start_matches('*');
        if normalized_name == filename
            && digest.len() == 64
            && digest.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(digest.to_ascii_lowercase());
        }
    }
    None
}

/// Constant-time SHA-256 verification helper for downloaded executables/archives.
pub fn verify_bytes_sha256(bytes: &[u8], expected_hex: &str) -> bool {
    use sha2::Digest;
    let expected = expected_hex.trim();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let actual_hex = hex::encode(sha2::Sha256::digest(bytes));
    actual_hex
        .as_bytes()
        .iter()
        .zip(expected.to_ascii_lowercase().as_bytes().iter())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

/// Wraps a spawned child process alongside its piped `stdout` so the child
/// stays alive for the full lifetime of an HTTP response stream and is killed
/// only when the stream finishes or the client disconnects.
pub struct ChildStdoutReader {
    _child: tokio::process::Child,
    stdout: tokio::process::ChildStdout,
    _permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl ChildStdoutReader {
    pub fn new(child: tokio::process::Child, stdout: tokio::process::ChildStdout) -> Self {
        Self {
            _child: child,
            stdout,
            _permit: None,
        }
    }

    /// Keeps a concurrency permit alive for as long as the child stream lives.
    pub fn with_permit(mut self, permit: tokio::sync::OwnedSemaphorePermit) -> Self {
        self._permit = Some(permit);
        self
    }
}

impl tokio::io::AsyncRead for ChildStdoutReader {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stdout).poll_read(cx, buf)
    }
}

pub fn is_valid_info_hash(raw: &str) -> bool {
    let trimmed = raw.trim();
    (trimmed.len() == 40 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()))
        || (trimmed.len() == 32
            && trimmed
                .bytes()
                .all(|b| matches!(b.to_ascii_uppercase(), b'A'..=b'Z' | b'2'..=b'7')))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_all_non_public_ip_ranges() {
        for blocked in [
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.254",
            "240.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "::ffff:127.0.0.1",
            "::ffff:100.64.0.1",
            "fc00::1",
            "fe80::1",
            "2001:db8::1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(is_blocked_ip(ip), "expected {blocked} to be blocked");
        }

        for allowed in [
            "8.8.8.8",
            "1.1.1.1",
            "93.184.216.34",
            "2606:2800:220:1:248:1893:25c8:1946",
        ] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(!is_blocked_ip(ip), "expected {allowed} to be allowed");
        }
    }

    #[tokio::test]
    async fn rejects_file_gopher_and_option_like_urls() {
        assert!(validate_ftp_target("file:///etc/passwd").await.is_err());
        assert!(validate_ftp_target("gopher://127.0.0.1:80/").await.is_err());
        assert!(validate_ftp_target("-o/tmp/pwn").await.is_err());
        assert!(validate_ftp_target("ftp://127.0.0.1/file").await.is_err());
        assert!(validate_ftp_target("ftp://100.64.0.1/file").await.is_err());

        assert!(
            validate_media_input_url("file:///etc/passwd", "http://127.0.0.1:11470")
                .await
                .is_err()
        );
        assert!(
            validate_media_input_url("concat:file:///etc/passwd", "http://127.0.0.1:11470")
                .await
                .is_err()
        );
        assert!(
            validate_media_input_url("http://169.254.169.254/latest", "http://127.0.0.1:11470")
                .await
                .is_err()
        );
        assert!(
            validate_media_input_url("http://127.0.0.1:11470/abc/0", "http://127.0.0.1:11470")
                .await
                .is_ok()
        );
    }

    #[test]
    fn parses_and_verifies_sha256sums() {
        use sha2::Digest;
        let data = b"verified-binary";
        let digest = hex::encode(sha2::Sha256::digest(data));
        let manifest = format!("{digest}  yt-dlp_linux\n");
        assert_eq!(
            parse_sha256sums(&manifest, "yt-dlp_linux").as_deref(),
            Some(digest.as_str())
        );
        assert!(verify_bytes_sha256(data, &digest));
        assert!(!verify_bytes_sha256(b"tampered", &digest));
    }

    #[test]
    fn allowlist_permits_lan_and_tailscale_but_blocks_metadata_and_broad_cidrs() {
        assert!(parse_allowlist_entry("0.0.0.0/0").is_none());
        assert!(parse_allowlist_entry("10.0.0.0/4").is_none());
        assert!(parse_allowlist_entry("localhost").is_none());
        assert!(parse_allowlist_entry("192.168.1.0/24").is_some());
        assert!(parse_allowlist_entry("100.64.0.0/10").is_some());

        set_private_host_allowlist("192.168.1.0/24, 100.64.0.5, 169.254.169.254");
        assert!(is_allowlisted(
            "192.168.1.42",
            "192.168.1.42".parse().unwrap()
        ));
        assert!(!is_allowlisted(
            "192.168.2.42",
            "192.168.2.42".parse().unwrap()
        ));
        assert!(is_allowlisted("100.64.0.5", "100.64.0.5".parse().unwrap()));
        assert!(!is_allowlisted(
            "169.254.169.254",
            "169.254.169.254".parse().unwrap()
        ));
        set_private_host_allowlist("");
    }

    #[test]
    fn validates_hex_and_base32_info_hashes() {
        assert!(is_valid_info_hash(
            "0123456789abcdef0123456789abcdef01234567"
        ));
        assert!(is_valid_info_hash("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"));
        assert!(!is_valid_info_hash("abc&tr=http://127.0.0.1:9999"));
        assert!(!is_valid_info_hash("too-short"));
    }
}
