use crate::net_security::{self, DEFAULT_MAX_REDIRECTS, DEFAULT_STREAM_READ_TIMEOUT};
use crate::routes::compat;
use crate::state::AppState;
use axum::{
    Router,
    body::Body,
    extract::{Path, Query},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
};
use futures_util::StreamExt;
use reqwest::Method;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct FtpQuery {
    pub lz: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FtpStreamBody {
    pub ftp_url: String,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/create", get(ftp_unsupported).post(ftp_unsupported))
        .route("/create/{key}", get(ftp_unsupported).post(ftp_unsupported))
        .route("/stream", get(ftp_unsupported))
        .route("/stream/{key}/{*file}", get(ftp_unsupported))
        .route("/{filename}", get(stream_ftp))
}

async fn ftp_unsupported() -> Response {
    compat::unsupported("FTP create/session compatibility routes")
}

const MAX_LZ_PARAM_BYTES: usize = 256 * 1024;
const MAX_LZ_JSON_CHARS: usize = 2 * 1024 * 1024;

async fn stream_ftp(Path(filename): Path<String>, Query(params): Query<FtpQuery>) -> Response {
    let lz_data = match params.lz {
        Some(lz) => lz,
        None => return (StatusCode::BAD_REQUEST, "Missing lz parameter").into_response(),
    };
    if lz_data.len() > MAX_LZ_PARAM_BYTES {
        return (StatusCode::BAD_REQUEST, "lz payload is too large").into_response();
    }

    let utf16_data = match lz_str::decompress_from_encoded_uri_component(&lz_data) {
        Some(s) => s,
        None => return (StatusCode::BAD_REQUEST, "Failed to decompress lz data").into_response(),
    };
    if utf16_data.len() > MAX_LZ_JSON_CHARS {
        return (
            StatusCode::BAD_REQUEST,
            "decompressed lz payload is too large",
        )
            .into_response();
    }
    let json_str = match String::from_utf16(&utf16_data) {
        Ok(s) => s,
        Err(_) => return (StatusCode::BAD_REQUEST, "Invalid UTF-16 in lz data").into_response(),
    };

    let body: FtpStreamBody = match serde_json::from_str(&json_str) {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                format!("Failed to parse FTP body: {e}"),
            )
                .into_response();
        }
    };

    let raw_url = body.ftp_url.trim();
    if let Ok(parsed) = url::Url::parse(raw_url)
        && net_security::is_allowed_http_scheme(&parsed)
    {
        return stream_http(parsed, &filename).await;
    }

    let (ftp_url, resolved_addrs) = match net_security::validate_ftp_target(raw_url).await {
        Ok(validated) => validated,
        Err(err) => return (err.status, err.message).into_response(),
    };

    stream_via_curl(ftp_url.as_str(), &resolved_addrs, &filename).await
}

async fn stream_http(url: url::Url, filename: &str) -> Response {
    let (response, _) = match net_security::safe_stream_with_redirects(
        Method::GET,
        url,
        HeaderMap::new(),
        DEFAULT_STREAM_READ_TIMEOUT,
        DEFAULT_MAX_REDIRECTS,
    )
    .await
    {
        Ok(pair) => pair,
        Err(err) => return (err.status, err.message).into_response(),
    };

    if !response.status().is_success() {
        return (
            StatusCode::BAD_GATEWAY,
            format!("Upstream returned {}", response.status()),
        )
            .into_response();
    }

    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .unwrap_or_else(|| {
            mime_guess::from_path(filename)
                .first_or_octet_stream()
                .to_string()
        });

    let stream = response
        .bytes_stream()
        .map(|result| result.map_err(std::io::Error::other));

    Response::builder()
        .header(axum::http::header::CONTENT_TYPE, content_type)
        .header(
            axum::http::header::CONTENT_DISPOSITION,
            compat::content_disposition_inline(filename),
        )
        .header("transferMode.dlna.org", compat::DLNA_TRANSFER_MODE)
        .header("contentFeatures.dlna.org", compat::DLNA_CONTENT_FEATURES)
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// Builds a curl `--resolve` value that pins `url`'s hostname to the already
/// validated socket addresses. Returns `None` for IP-literal URLs (curl
/// connects to them directly, so there is nothing to re-resolve).
fn curl_resolve_arg(url: &url::Url, addrs: &[std::net::SocketAddr]) -> Option<String> {
    let host = url.host_str()?.trim_matches(['[', ']']);
    if host.parse::<std::net::IpAddr>().is_ok() || addrs.is_empty() {
        return None;
    }
    let port = crate::net_security::default_port(url);
    let addresses = addrs
        .iter()
        .map(|addr| match addr.ip() {
            std::net::IpAddr::V4(ip) => ip.to_string(),
            std::net::IpAddr::V6(ip) => format!("[{ip}]"),
        })
        .collect::<Vec<_>>()
        .join(",");
    Some(format!("{host}:{port}:{addresses}"))
}

async fn stream_via_curl(
    url: &str,
    resolved_addrs: &[std::net::SocketAddr],
    filename: &str,
) -> Response {
    use tokio_util::io::ReaderStream;

    static FTP_SLOTS: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    let slots = FTP_SLOTS.get_or_init(|| std::sync::Arc::new(tokio::sync::Semaphore::new(4)));
    let Ok(permit) = slots.clone().try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "Too many concurrent FTP streams",
        )
            .into_response();
    };

    let mut cmd = tokio::process::Command::new("curl");
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.kill_on_drop(true);
    cmd.args([
        "-sS",
        "--proto",
        "=ftp,ftps",
        "--proto-redir",
        "=ftp,ftps",
        "--connect-timeout",
        "15",
        "--speed-limit",
        "1024",
        "--speed-time",
        "30",
    ]);
    if let Ok(parsed) = url::Url::parse(url)
        && let Some(resolve) = curl_resolve_arg(&parsed, resolved_addrs)
    {
        cmd.args(["--resolve", &resolve]);
    }
    cmd.args(["--", url])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let msg = if cfg!(windows) {
                format!("FTP streaming requires curl to be installed: {e}")
            } else {
                format!("Failed to spawn curl: {e}")
            };
            return (StatusCode::INTERNAL_SERVER_ERROR, msg).into_response();
        }
    };

    let stdout = match child.stdout.take() {
        Some(s) => s,
        None => return (StatusCode::INTERNAL_SERVER_ERROR, "No stdout").into_response(),
    };

    let stream =
        ReaderStream::new(net_security::ChildStdoutReader::new(child, stdout).with_permit(permit));
    let content_type = mime_guess::from_path(filename)
        .first_or_octet_stream()
        .to_string();

    Response::builder()
        .header(axum::http::header::CONTENT_TYPE, content_type)
        .header(
            axum::http::header::CONTENT_DISPOSITION,
            compat::content_disposition_inline(filename),
        )
        .header("transferMode.dlna.org", compat::DLNA_TRANSFER_MODE)
        .header("contentFeatures.dlna.org", compat::DLNA_CONTENT_FEATURES)
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[cfg(test)]
mod tests {
    use super::curl_resolve_arg;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    #[test]
    fn resolve_pins_hostname_but_not_ip_literals() {
        let url = url::Url::parse("ftp://files.example.com/movie.mkv").unwrap();
        let addrs = vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 21),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 21),
        ];
        assert_eq!(
            curl_resolve_arg(&url, &addrs).as_deref(),
            Some("files.example.com:21:203.0.113.10,[::1]")
        );

        let ip_literal = url::Url::parse("ftp://203.0.113.10/movie.mkv").unwrap();
        assert_eq!(curl_resolve_arg(&ip_literal, &addrs), None);
    }
}
