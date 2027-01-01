//! A single-upstream HTTP forward proxy used to keep external media tools
//! (FFmpeg for casting) pinned to the addresses that were validated by
//! `net_security`.
//!
//! FFmpeg accepts `-http_proxy` for both HTTP and HTTPS URLs. By pointing it at
//! this loopback proxy, FFmpeg keeps the original URL/hostname (so TLS
//! verification and Host semantics stay intact) while every TCP connection is
//! made by us to the exact socket addresses validated earlier. A DNS answer
//! that changes between validation and use (DNS rebinding) can therefore never
//! redirect FFmpeg to a private address.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

const MAX_PROXY_HEADER_BYTES: usize = 64 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub struct PinnedHttpProxy {
    url: String,
    task: tokio::task::JoinHandle<()>,
}

impl PinnedHttpProxy {
    /// Starts a loopback proxy that only connects to `addrs` for requests
    /// targeting `allowed_host` (and its default/URL port). The listener is
    /// bound to an ephemeral loopback port.
    pub fn start(
        allowed_host: &str,
        allowed_port: u16,
        addrs: Vec<SocketAddr>,
    ) -> std::io::Result<Self> {
        let std_listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        std_listener.set_nonblocking(true)?;
        let listener = TcpListener::from_std(std_listener)?;
        let port = listener.local_addr()?.port();
        let allowed_host = allowed_host.trim_matches(['[', ']']).to_ascii_lowercase();
        let addrs = Arc::new(addrs);

        let task = tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let host = allowed_host.clone();
                let addrs = addrs.clone();
                tokio::spawn(async move {
                    if let Err(error) = handle_connection(client, &host, allowed_port, &addrs).await
                    {
                        tracing::debug!(%error, "pinned media proxy connection ended");
                    }
                });
            }
        });

        Ok(Self {
            url: format!("http://127.0.0.1:{port}"),
            task,
        })
    }

    pub fn url(&self) -> &str {
        &self.url
    }
}

impl Drop for PinnedHttpProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn handle_connection(
    mut client: TcpStream,
    allowed_host: &str,
    allowed_port: u16,
    addrs: &[SocketAddr],
) -> std::io::Result<()> {
    let mut buffer = Vec::with_capacity(1024);
    let header_end = loop {
        if let Some(pos) = find_header_end(&buffer) {
            break pos;
        }
        if buffer.len() >= MAX_PROXY_HEADER_BYTES {
            return write_simple_response(&mut client, 431, "Request Header Fields Too Large")
                .await;
        }
        let read = tokio::time::timeout(Duration::from_secs(10), client.read_buf(&mut buffer))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "proxy header timeout")
            })??;
        if read == 0 {
            return Ok(());
        }
    };

    let head = &buffer[..header_end];
    let first_line_end = head
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(head.len());
    let first_line = String::from_utf8_lossy(&head[..first_line_end]);
    let mut parts = first_line.split_whitespace();
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        let _ = write_simple_response(&mut client, 400, "Bad Request").await;
        return Ok(());
    };
    if parts.next().is_some() {
        let _ = write_simple_response(&mut client, 400, "Bad Request").await;
        return Ok(());
    }

    let leftover = &buffer[header_end..];

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = parse_authority(target) else {
            let _ = write_simple_response(&mut client, 400, "Bad Request").await;
            return Ok(());
        };
        if !host.eq_ignore_ascii_case(allowed_host) || port != allowed_port {
            let _ = write_simple_response(&mut client, 403, "Forbidden").await;
            return Ok(());
        }
        let mut upstream = match connect_pinned(addrs).await {
            Some(stream) => stream,
            None => {
                let _ = write_simple_response(&mut client, 502, "Bad Gateway").await;
                return Ok(());
            }
        };
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        client.flush().await?;
        if !leftover.is_empty() {
            upstream.write_all(leftover).await?;
        }
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        return Ok(());
    }

    // Plain HTTP forward-proxy request (absolute-form URI).
    let Ok(mut url) = Url::parse(target) else {
        let _ = write_simple_response(&mut client, 400, "Bad Request").await;
        return Ok(());
    };
    if url.scheme() != "http" || !url.username().is_empty() || url.password().is_some() {
        let _ = write_simple_response(&mut client, 400, "Bad Request").await;
        return Ok(());
    }
    let host = url.host_str().unwrap_or_default();
    let port = url.port_or_known_default().unwrap_or(80);
    if !host.eq_ignore_ascii_case(allowed_host) || port != allowed_port {
        let _ = write_simple_response(&mut client, 403, "Forbidden").await;
        return Ok(());
    }
    let mut path_and_query = url.path().to_string();
    if let Some(query) = url.query() {
        path_and_query.push('?');
        path_and_query.push_str(query);
    }
    if !path_and_query.starts_with('/') {
        path_and_query.insert(0, '/');
    }
    let _ = url.set_username("");

    let rewritten_head = rewrite_origin_form_head(head, first_line_end, &path_and_query, version);
    let mut upstream = match connect_pinned(addrs).await {
        Some(stream) => stream,
        None => {
            let _ = write_simple_response(&mut client, 502, "Bad Gateway").await;
            return Ok(());
        }
    };
    upstream.write_all(&rewritten_head).await?;
    if !leftover.is_empty() {
        upstream.write_all(leftover).await?;
    }
    upstream.flush().await?;
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|position| position + 4)
}

fn parse_authority(target: &str) -> Option<(&str, u16)> {
    if let Some(rest) = target.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = tail.strip_prefix(':')?.parse::<u16>().ok()?;
        return Some((host, port));
    }
    let (host, port) = target.rsplit_once(':')?;
    if host.is_empty() || host.contains(':') {
        return None;
    }
    Some((host, port.parse::<u16>().ok()?))
}

fn rewrite_origin_form_head(
    head: &[u8],
    first_line_end: usize,
    path_and_query: &str,
    version: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(head.len() + path_and_query.len());
    let method_end = head.iter().position(|byte| *byte == b' ').unwrap_or(0);
    out.extend_from_slice(&head[..method_end]);
    out.push(b' ');
    out.extend_from_slice(path_and_query.as_bytes());
    out.push(b' ');
    out.extend_from_slice(version.as_bytes());
    out.extend_from_slice(b"\r\n");

    // Copy remaining header lines, dropping hop-by-hop proxy headers.
    let rest = &head[first_line_end + 2..];
    for line in rest.split(|byte| *byte == b'\n') {
        let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
        if trimmed.is_empty() {
            continue;
        }
        let name_end = trimmed
            .iter()
            .position(|byte| *byte == b':')
            .unwrap_or(trimmed.len());
        let name = String::from_utf8_lossy(&trimmed[..name_end]);
        if name.eq_ignore_ascii_case("proxy-connection")
            || name.eq_ignore_ascii_case("proxy-authorization")
        {
            continue;
        }
        out.extend_from_slice(trimmed);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

async fn connect_pinned(addrs: &[SocketAddr]) -> Option<TcpStream> {
    for addr in addrs {
        match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Some(stream),
            _ => continue,
        }
    }
    None
}

async fn write_simple_response(
    client: &mut TcpStream,
    status: u16,
    reason: &str,
) -> std::io::Result<()> {
    let response =
        format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    client.write_all(response.as_bytes()).await?;
    client.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    async fn read_http_request(stream: &mut TcpStream) -> String {
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let read = stream.read(&mut chunk).await.unwrap();
            if read == 0 {
                break;
            }
            buffer.extend_from_slice(&chunk[..read]);
            if buffer.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        String::from_utf8_lossy(&buffer).into_owned()
    }

    async fn read_http_response(stream: &mut TcpStream) -> String {
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let read = stream.read(&mut chunk).await.unwrap();
            if read == 0 {
                break;
            }
            buffer.extend_from_slice(&chunk[..read]);
            if let Some(header_end) = buffer
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
                .map(|position| position + 4)
            {
                let headers = String::from_utf8_lossy(&buffer[..header_end]);
                let content_length = headers
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                if buffer.len() >= header_end + content_length {
                    break;
                }
            }
        }
        String::from_utf8_lossy(&buffer).into_owned()
    }

    #[tokio::test]
    async fn proxy_rewrites_absolute_form_and_rejects_other_hosts() {
        let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut stream, _) = upstream.accept().await.unwrap();
            let request = read_http_request(&mut stream).await;
            assert!(
                request.starts_with("GET /path?x=1 HTTP/1.1\r\n"),
                "{request}"
            );
            assert!(request.to_ascii_lowercase().contains("host: example.test"));
            assert!(!request.to_ascii_lowercase().contains("proxy-connection"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        });

        let proxy =
            PinnedHttpProxy::start("example.test", 80, vec![upstream_addr]).expect("proxy starts");
        let proxy_addr = proxy.url().trim_start_matches("http://").to_string();
        let mut client = TcpStream::connect(&proxy_addr).await.unwrap();
        client
            .write_all(
                b"GET http://example.test/path?x=1 HTTP/1.1\r\nHost: example.test\r\nProxy-Connection: keep-alive\r\n\r\n",
            )
            .await
            .unwrap();
        let response = read_http_response(&mut client).await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.ends_with("\r\n\r\nok"), "{response}");
        upstream_task.await.unwrap();

        let mut rejected = TcpStream::connect(&proxy_addr).await.unwrap();
        rejected
            .write_all(b"CONNECT other.test:443 HTTP/1.1\r\nHost: other.test:443\r\n\r\n")
            .await
            .unwrap();
        let response = read_http_response(&mut rejected).await;
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    }

    #[tokio::test]
    async fn proxy_tunnels_connect_to_pinned_address() {
        let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut stream, _) = upstream.accept().await.unwrap();
            let mut buffer = [0u8; 32];
            let read = stream.read(&mut buffer).await.unwrap();
            stream.write_all(&buffer[..read]).await.unwrap();
        });

        let proxy = PinnedHttpProxy::start("example.test", 443, vec![upstream_addr]).unwrap();
        let proxy_addr = proxy.url().trim_start_matches("http://").to_string();
        let mut client = TcpStream::connect(&proxy_addr).await.unwrap();
        client
            .write_all(b"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n")
            .await
            .unwrap();
        let response = read_http_response(&mut client).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        client.write_all(b"hello").await.unwrap();
        let mut echo = [0u8; 5];
        client.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"hello");
        upstream_task.await.unwrap();
    }
}
