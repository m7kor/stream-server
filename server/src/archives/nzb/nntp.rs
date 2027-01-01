use anyhow::{Result, anyhow};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_native_tls::{TlsConnector, TlsStream};

const MAX_NNTP_RESPONSE_LINE_BYTES: usize = 64 * 1024;
const MAX_NNTP_BODY_LINE_BYTES: usize = 4 * 1024 * 1024;

#[allow(dead_code)]
pub struct NntpClient {
    stream: BufReader<Box<dyn Connection + Send + Unpin>>, // Dynamic dispatch to handle Plain vs TLS or Enum
                                                           // OR use an enum to avoid dyn overhead, but dyn is easier to write initially
}

// Helper trait to unify TcpStream and TlsStream
#[allow(dead_code)]
pub trait Connection: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> Connection for T {}

enum StreamType {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

// To use BufReader we need strictly AsyncRead + AsyncWrite on the enum or box.
// Let's implement AsyncRead/Write for StreamType wrapper to make things clean.

use std::pin::Pin;
use std::task::{Context, Poll};

struct NntpStream {
    inner: StreamType,
}

impl tokio::io::AsyncRead for NntpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut self.inner {
            StreamType::Plain(s) => Pin::new(s).poll_read(cx, buf),
            StreamType::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl tokio::io::AsyncWrite for NntpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut self.inner {
            StreamType::Plain(s) => Pin::new(s).poll_write(cx, buf),
            StreamType::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.inner {
            StreamType::Plain(s) => Pin::new(s).poll_flush(cx),
            StreamType::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.inner {
            StreamType::Plain(s) => Pin::new(s).poll_shutdown(cx),
            StreamType::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

pub struct Client {
    stream: BufReader<NntpStream>,
}

impl Client {
    pub async fn connect(host: &str, port: u16, ssl: bool) -> Result<Self> {
        let addr = format!("{}:{}", host, port);
        tracing::debug!("Connecting to NNTP server at {}", addr);

        let tcp = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            connect_public_nntp(host, port),
        )
        .await
        .map_err(|_| anyhow!("Timed out connecting to NNTP server {addr}"))??;

        let stream = if ssl {
            let connector = native_tls::TlsConnector::builder().build()?;
            let connector = TlsConnector::from(connector);
            // Verify domain? usually yes, but legacy app might not strict check.
            // Using host as domain.
            let tls_stream = connector.connect(host, tcp).await?;
            NntpStream {
                inner: StreamType::Tls(Box::new(tls_stream)),
            }
        } else {
            NntpStream {
                inner: StreamType::Plain(tcp),
            }
        };

        let mut client = Client {
            stream: BufReader::new(stream),
        };

        // Read initial greeting
        // 200 Service available, posting allowed
        // 201 Service available, posting prohibited
        let response = client.read_response().await?;
        if !response.starts_with("200") && !response.starts_with("201") {
            return Err(anyhow!("Unexpected NNTP greeting: {}", response));
        }

        Ok(client)
    }

    pub async fn authenticate(&mut self, user: &str, pass: &str) -> Result<()> {
        if contains_crlf(user) || contains_crlf(pass) {
            return Err(anyhow!("Invalid control characters in NNTP credentials"));
        }
        self.send_command(&format!("AUTHINFO USER {}", user))
            .await?;
        let response = self.read_response().await?;

        if response.starts_with("381") {
            // Password required
            self.send_command(&format!("AUTHINFO PASS {}", pass))
                .await?;
            let response = self.read_response().await?;
            if !response.starts_with("281") {
                return Err(anyhow!("NNTP Authentication failed: {}", response));
            }
        } else if !response.starts_with("281") {
            return Err(anyhow!(
                "NNTP Authentication failed (User stage): {}",
                response
            ));
        }

        Ok(())
    }

    // Select group isn't strictly necessary if using message-id, but good practice?
    // "Most servers do not require the GROUP command to be used if the article is being retrieved by message-id"
    // We will implement body fetch by Message-ID.

    pub async fn fetch_body(&mut self, message_id: &str) -> Result<Vec<u8>> {
        if contains_crlf(message_id) {
            return Err(anyhow!("Invalid control characters in NNTP message ID"));
        }
        // Encapsulate ID in <> if not present
        let msg_id = if message_id.starts_with('<') {
            message_id.to_string()
        } else {
            format!("<{}>", message_id)
        };

        self.send_command(&format!("BODY {}", msg_id)).await?;
        let response = self.read_response().await?;

        if !response.starts_with("222") {
            return Err(anyhow!("Failed to fetch body for {}: {}", msg_id, response));
        }

        // Read until the single-dot terminator. Read as raw bytes: yEnc payloads
        // are binary and are not guaranteed to be valid UTF-8 per line.
        const MAX_NNTP_BODY_BYTES: usize = 16 * 1024 * 1024;
        let mut body = Vec::new();
        loop {
            let line = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                read_line_bytes_limited(&mut self.stream, MAX_NNTP_BODY_LINE_BYTES),
            )
            .await
            .map_err(|_| anyhow!("Timed out reading NNTP article body"))??;
            let Some(line) = line else {
                break; // EOF
            };

            if matches!(line.as_slice(), b".\r\n" | b".\n" | b".") {
                break;
            }
            if body.len().saturating_add(line.len()) > MAX_NNTP_BODY_BYTES {
                return Err(anyhow!("NNTP article body exceeded maximum allowed size"));
            }

            // Dot-unstuffing: a data line starting with ".." lost one leading dot.
            if line.starts_with(b"..") {
                body.extend_from_slice(&line[1..]);
            } else {
                body.extend_from_slice(&line);
            }
        }

        Ok(body)
    }

    async fn send_command(&mut self, cmd: &str) -> Result<()> {
        self.stream.write_all(cmd.as_bytes()).await?;
        self.stream.write_all(b"\r\n").await?;
        self.stream.flush().await?;
        Ok(())
    }

    async fn read_response(&mut self) -> Result<String> {
        let line = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            read_line_bytes_limited(&mut self.stream, MAX_NNTP_RESPONSE_LINE_BYTES),
        )
        .await
        .map_err(|_| anyhow!("Timed out waiting for NNTP response"))??;
        let Some(line) = line else {
            return Err(anyhow!("NNTP server closed the connection"));
        };
        let line = String::from_utf8_lossy(&line);
        Ok(line.trim_end().to_string())
    }
}

/// Reads one newline-terminated line as raw bytes, enforcing a hard ceiling so
/// a hostile or broken server cannot make the client allocate without bound.
/// Returns `Ok(None)` on a clean EOF with no pending bytes.
async fn read_line_bytes_limited<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return if out.is_empty() {
                Ok(None)
            } else {
                Ok(Some(out))
            };
        }
        let (chunk_len, found_newline) = match available.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos + 1, true),
            None => (available.len(), false),
        };
        if out.len().saturating_add(chunk_len) > limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "NNTP line exceeded maximum allowed size",
            ));
        }
        out.extend_from_slice(&available[..chunk_len]);
        reader.consume(chunk_len);
        if found_newline {
            return Ok(Some(out));
        }
    }
}

fn contains_crlf(value: &str) -> bool {
    value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

async fn connect_public_nntp(host: &str, port: u16) -> Result<TcpStream> {
    let synthetic = url::Url::parse(&format!("http://{host}:{port}/"))
        .map_err(|_| anyhow!("Invalid NNTP host"))?;
    let addrs = crate::net_security::resolve_public_addrs(&synthetic)
        .await
        .map_err(|e| anyhow!("NNTP target rejected: {e}"))?;
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = Some(err),
        }
    }
    Err(anyhow!(
        "Failed to connect to validated NNTP address: {:?}",
        last_err
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn line_reader_preserves_non_utf8_bytes_and_enforces_limit() {
        let data = b"abc\r\n\xff\xfe\n".to_vec();
        let mut reader = BufReader::new(data.as_slice());
        let first = read_line_bytes_limited(&mut reader, 16)
            .await
            .expect("first line")
            .expect("line present");
        assert_eq!(first, b"abc\r\n");
        let second = read_line_bytes_limited(&mut reader, 16)
            .await
            .expect("second line")
            .expect("line present");
        assert_eq!(second, b"\xff\xfe\n");
        assert!(
            read_line_bytes_limited(&mut reader, 16)
                .await
                .expect("eof")
                .is_none()
        );

        let mut too_small = BufReader::new(&b"abcdefgh\n"[..]);
        let error = read_line_bytes_limited(&mut too_small, 4)
            .await
            .expect_err("oversized line must fail");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }
}
