use crate::net_security::{self, DEFAULT_MAX_REDIRECTS, DEFAULT_STREAM_READ_TIMEOUT};
use axum::{
    extract::{Path, Query},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use reqwest::Method;
use std::collections::HashMap;
use url::Url;

const ALLOWED_CUSTOM_REQ_HEADERS: &[&str] = &[
    "accept",
    "accept-language",
    "authorization",
    "cookie",
    "origin",
    "range",
    "if-range",
    "referer",
    "user-agent",
];

const ALLOWED_CUSTOM_RES_HEADERS: &[&str] =
    &["accept-ranges", "cache-control", "content-disposition"];

fn is_allowed_custom_req_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    ALLOWED_CUSTOM_REQ_HEADERS.contains(&lower.as_str())
}

fn is_allowed_custom_res_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    ALLOWED_CUSTOM_RES_HEADERS.contains(&lower.as_str())
}

pub async fn proxy_root_handler(
    raw_query: axum::extract::RawQuery,
    params: Query<HashMap<String, String>>,
    headers: HeaderMap,
    method: Method,
) -> impl IntoResponse {
    proxy_request(String::new(), raw_query, params, headers, method).await
}

pub async fn proxy_handler(
    Path(rest): Path<String>,
    raw_query: axum::extract::RawQuery,
    params: Query<HashMap<String, String>>,
    headers: HeaderMap,
    method: Method,
) -> impl IntoResponse {
    proxy_request(rest, raw_query, params, headers, method).await
}

async fn proxy_request(
    rest: String,
    axum::extract::RawQuery(raw_query): axum::extract::RawQuery,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    method: Method,
) -> impl IntoResponse {
    let mut target_url = String::new();
    let mut custom_headers: Vec<(String, String)> = Vec::new();
    let mut custom_response_headers: Vec<(String, String)> = Vec::new();
    let mut is_path_format = false;

    if let Some(d) = params.get("d") {
        target_url = d.clone();
        if let Some(q) = raw_query.as_deref() {
            for (key, val) in url::form_urlencoded::parse(q.as_bytes()) {
                match key.as_ref() {
                    "h" => {
                        if let Some((name, value)) = val.split_once(':') {
                            let trimmed_name = name.trim();
                            if is_allowed_custom_req_header(trimmed_name) {
                                custom_headers
                                    .push((trimmed_name.to_string(), value.trim().to_string()));
                            }
                        }
                    }
                    "r" => {
                        if let Some((name, value)) = val.split_once(':') {
                            let trimmed_name = name.trim();
                            if is_allowed_custom_res_header(trimmed_name) {
                                custom_response_headers
                                    .push((trimmed_name.to_string(), value.trim().to_string()));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    } else {
        is_path_format = true;
        let (query_seg, path_seg) = match rest.split_once('/') {
            Some((q, p)) => (q, p),
            None => (rest.as_str(), ""),
        };

        for (key, val) in url::form_urlencoded::parse(query_seg.as_bytes()) {
            match key.as_ref() {
                "d" => target_url = val.into_owned(),
                "h" => {
                    if let Some((name, value)) = val.split_once(':') {
                        let trimmed_name = name.trim();
                        if is_allowed_custom_req_header(trimmed_name) {
                            custom_headers
                                .push((trimmed_name.to_string(), value.trim().to_string()));
                        }
                    }
                }
                "r" => {
                    if let Some((name, value)) = val.split_once(':') {
                        let trimmed_name = name.trim();
                        if is_allowed_custom_res_header(trimmed_name) {
                            custom_response_headers
                                .push((trimmed_name.to_string(), value.trim().to_string()));
                        }
                    }
                }
                _ => {}
            }
        }

        if !target_url.is_empty() {
            if !path_seg.is_empty() {
                if !target_url.ends_with('/') {
                    target_url.push('/');
                }
                target_url.push_str(path_seg);
            }
        } else {
            target_url = rest.clone();
        }
    }

    let mut url = match Url::parse(&target_url) {
        Ok(u) => u,
        Err(_) => return (StatusCode::BAD_REQUEST, "Invalid target URL").into_response(),
    };

    if is_path_format && let Some(q) = raw_query {
        url.set_query(Some(&q));
    }

    if !net_security::is_allowed_http_scheme(&url) {
        return (StatusCode::BAD_REQUEST, "Unsupported proxy URL scheme").into_response();
    }

    let mut upstream_headers = HeaderMap::new();
    let allowed_req_headers = [
        "accept",
        "accept-language",
        "range",
        "if-range",
        "user-agent",
    ];
    for name in allowed_req_headers {
        if let Some(value) = headers.get(name)
            && let Ok(header_name) = HeaderName::from_bytes(name.as_bytes())
        {
            upstream_headers.insert(header_name, value.clone());
        }
    }
    // Never forward Accept-Encoding: reqwest is built without gzip/brotli
    // auto-decompression, so compressed playlists without `.m3u8` suffix
    // would be corrupted by UTF-8 rewriting.
    for (name, value) in &custom_headers {
        if let (Ok(header_name), Ok(header_value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            upstream_headers.insert(header_name, header_value);
        }
    }

    let (response, final_url) = match net_security::safe_stream_with_redirects(
        method,
        url,
        upstream_headers,
        DEFAULT_STREAM_READ_TIMEOUT,
        DEFAULT_MAX_REDIRECTS,
    )
    .await
    {
        Ok(pair) => pair,
        Err(err) => return (err.status, err.message).into_response(),
    };

    let status = response.status();
    let mut res_builder = Response::builder().status(status);
    let res_headers = response.headers().clone();

    let content_type = res_headers
        .get(header::CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    let is_playlist = final_url.path().ends_with(".m3u8")
        || final_url.path().ends_with(".m3u")
        || content_type.contains("mpegurl");

    let allowed_res_headers = [
        "accept-ranges",
        "content-type",
        "content-range",
        "last-modified",
        "etag",
        "date",
    ];
    for name in allowed_res_headers {
        if let Some(value) = res_headers.get(name) {
            res_builder = res_builder.header(name, value);
        }
    }
    // When rewriting a playlist, Content-Length and Content-Encoding from upstream
    // no longer match the rewritten UTF-8 response body.
    if !is_playlist {
        for name in ["content-length", "content-encoding"] {
            if let Some(value) = res_headers.get(name) {
                res_builder = res_builder.header(name, value);
            }
        }
    }

    for (name, value) in custom_response_headers {
        res_builder = res_builder.header(name, value);
    }

    if is_playlist {
        const MAX_PLAYLIST_BYTES: usize = 5 * 1024 * 1024;
        let body_bytes = match net_security::read_body_limited(response, MAX_PLAYLIST_BYTES).await {
            Ok(bytes) => bytes,
            Err(err) => return (err.status, err.message).into_response(),
        };
        let body = String::from_utf8_lossy(&body_bytes);
        let rewritten = rewrite_playlist(&body, &final_url, &custom_headers);
        return match res_builder.body(axum::body::Body::from(rewritten)) {
            Ok(resp) => resp.into_response(),
            Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "Response error").into_response(),
        };
    }

    let stream = response.bytes_stream();
    match res_builder.body(axum::body::Body::from_stream(stream)) {
        Ok(resp) => resp.into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "Response error").into_response(),
    }
}

fn build_proxy_uri(absolute_uri: &str, custom_headers: &[(String, String)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.append_pair("d", absolute_uri);
    for (name, value) in custom_headers {
        serializer.append_pair("h", &format!("{name}:{value}"));
    }
    format!("/proxy/?{}", serializer.finish())
}

fn rewrite_playlist(body: &str, base_url: &Url, custom_headers: &[(String, String)]) -> String {
    // Playlist URIs are consumed by players and may end up in history, logs or
    // crash reports. Forward credential headers on the initial playlist fetch,
    // but never embed them in rewritten segment URLs.
    let headers_for_urls: Vec<(String, String)> = custom_headers
        .iter()
        .filter(|(name, _)| {
            !matches!(
                name.to_ascii_lowercase().as_str(),
                "authorization" | "cookie"
            )
        })
        .cloned()
        .collect();
    let mut rewritten = String::new();
    for line in body.lines() {
        if line.is_empty() {
            rewritten.push('\n');
            continue;
        }
        if line.starts_with('#') {
            if let Some(start) = line.find("URI=\"") {
                let rest = &line[start + 5..];
                if let Some(end) = rest.find('"') {
                    let uri = &rest[..end];
                    let absolute_uri = if uri.contains("://") {
                        uri.to_string()
                    } else {
                        base_url
                            .join(uri)
                            .map(|u: Url| u.to_string())
                            .unwrap_or_else(|_| uri.to_string())
                    };
                    let proxy_uri = build_proxy_uri(&absolute_uri, &headers_for_urls);
                    rewritten.push_str(&line[..start + 5]);
                    rewritten.push_str(&proxy_uri);
                    rewritten.push_str(&rest[end..]);
                    rewritten.push('\n');
                    continue;
                }
            }
            rewritten.push_str(line);
            rewritten.push('\n');
        } else {
            let absolute_uri = if line.contains("://") {
                line.to_string()
            } else {
                base_url
                    .join(line)
                    .map(|u: Url| u.to_string())
                    .unwrap_or_else(|_| line.to_string())
            };
            let proxy_uri = build_proxy_uri(&absolute_uri, &headers_for_urls);
            rewritten.push_str(&proxy_uri);
            rewritten.push('\n');
        }
    }
    rewritten
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_header_allowlists_block_sensitive_headers() {
        assert!(is_allowed_custom_req_header("Referer"));
        assert!(is_allowed_custom_req_header("User-Agent"));
        assert!(!is_allowed_custom_req_header("Host"));
        assert!(!is_allowed_custom_req_header("X-Stremio-Token"));
        assert!(!is_allowed_custom_req_header("Transfer-Encoding"));

        assert!(is_allowed_custom_res_header("Cache-Control"));
        assert!(!is_allowed_custom_res_header("Content-Type"));
        assert!(!is_allowed_custom_res_header("Set-Cookie"));
        assert!(!is_allowed_custom_res_header("Access-Control-Allow-Origin"));
        assert!(!is_allowed_custom_res_header("Location"));
    }

    #[test]
    fn playlist_rewrite_preserves_allowed_custom_headers() {
        let base = Url::parse("https://cdn.example.com/live/master.m3u8").unwrap();
        let headers = vec![("Referer".to_string(), "https://site.example".to_string())];
        let body = "#EXTM3U\nseg0.ts\n";
        let out = rewrite_playlist(body, &base, &headers);
        assert!(out.contains("/proxy/?"));
        assert!(out.contains("h=Referer%3Ahttps%3A%2F%2Fsite.example"));
        assert!(out.contains("https%3A%2F%2Fcdn.example.com%2Flive%2Fseg0.ts"));
    }

    #[test]
    fn playlist_rewrite_never_embeds_credentials_in_segment_urls() {
        let base = Url::parse("https://cdn.example.com/live/master.m3u8").unwrap();
        let headers = vec![
            ("Referer".to_string(), "https://site.example".to_string()),
            ("Authorization".to_string(), "Bearer secret".to_string()),
            ("Cookie".to_string(), "session=secret".to_string()),
        ];
        let out = rewrite_playlist("#EXTM3U\nseg0.ts\n", &base, &headers);
        assert!(out.contains("h=Referer%3Ahttps%3A%2F%2Fsite.example"));
        assert!(!out.to_ascii_lowercase().contains("secret"));
        assert!(!out.to_ascii_lowercase().contains("authorization"));
        assert!(!out.to_ascii_lowercase().contains("cookie"));
    }

    #[tokio::test]
    async fn rewritten_proxy_root_uri_matches_router_and_is_not_404() {
        use axum::{Router, body::Body, http::Request, routing::any};
        use tower::ServiceExt;

        let uri = build_proxy_uri("http://127.0.0.1:9/blocked", &[]);
        assert!(uri.starts_with("/proxy/?"));
        let app: Router = Router::new()
            .route("/proxy", any(proxy_root_handler))
            .route("/proxy/", any(proxy_root_handler))
            .route("/proxy/{*rest}", any(proxy_handler));
        for test_uri in [
            uri.as_str(),
            "/proxy?d=http%3A%2F%2F127.0.0.1%3A9%2Fblocked",
            "/proxy/d=http%3A%2F%2F127.0.0.1%3A9%2Fblocked/seg.ts",
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(test_uri)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            // SSRF guard must reject loopback upstream (400/403), proving every
            // proxy path form matched a handler instead of returning 404.
            assert_ne!(
                response.status(),
                StatusCode::NOT_FOUND,
                "route returned 404 for {test_uri}"
            );
            assert!(
                response.status().is_client_error(),
                "expected 4xx SSRF rejection for {test_uri}, got {}",
                response.status()
            );
        }
    }
}
