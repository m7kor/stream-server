use crate::archives::nzb::session::{NzbConfig, NzbServerConfig, NzbSession};
use crate::net_security::{self, DEFAULT_MAX_REDIRECTS, DEFAULT_REQUEST_TIMEOUT};
use crate::state::AppState;
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
    routing::get,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
// use std::path::PathBuf;

#[derive(Deserialize, Debug)]
struct NzbServer {
    host: String,
    port: u16,
    user: Option<String>,
    pass: Option<String>,
    ssl: bool,
    connections: u32,
}

#[derive(Deserialize, Debug)]
struct CreateNzbBody {
    servers: Vec<NzbServer>,
    #[serde(rename = "nzbUrl")]
    nzb_url: String,
}

#[derive(Serialize)]
struct CreateResponse {
    key: String,
}

#[derive(Deserialize)]
pub struct NzbCreateQuery {
    pub lz: Option<String>,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct NzbLzPayload {
    url: Option<String>,
    #[serde(default)]
    urls: Vec<String>,
    servers: Vec<String>,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/create",
            get(create_session_auto).post(create_session_auto),
        )
        .route(
            "/create/{key}",
            get(create_session_with_key).post(create_session_with_key),
        )
        .route("/stream", get(stream_nzb_query))
        .route("/stream/{key}/{*file}", get(stream_nzb_file))
}

async fn create_session_auto(
    State(state): State<AppState>,
    method: axum::http::Method,
    Query(query): Query<NzbCreateQuery>,
    body: axum::body::Bytes,
) -> Response {
    let key = Uuid::new_v4().to_string();
    create_session_internal(state, key, method, query, body).await
}

async fn create_session_with_key(
    State(state): State<AppState>,
    Path(key): Path<String>,
    method: axum::http::Method,
    Query(query): Query<NzbCreateQuery>,
    body: axum::body::Bytes,
) -> Response {
    create_session_internal(state, key, method, query, body).await
}

const MAX_LZ_PARAM_BYTES: usize = 256 * 1024;
const MAX_LZ_JSON_CHARS: usize = 2 * 1024 * 1024;
const MAX_NZB_CONNECTIONS: u32 = 64;
const MAX_SESSION_KEY_LEN: usize = 256;

fn validate_session_key(key: &str) -> Result<(), StatusCode> {
    if key.is_empty()
        || key.len() > MAX_SESSION_KEY_LEN
        || key.contains('/')
        || key.contains('\\')
        || key.chars().any(|c| c.is_control())
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(())
}

fn validate_nzb_server(server: &NzbServerConfig) -> Result<(), String> {
    let host = server.host.trim();
    if host.is_empty()
        || host.len() > 253
        || host.contains('/')
        || host.contains('\\')
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("Invalid NZB server host".to_string());
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if net_security::is_blocked_ip(ip) {
            return Err("NZB server host resolves to a blocked address".to_string());
        }
    } else {
        let lower = host.trim_end_matches('.').to_ascii_lowercase();
        if lower == "localhost" || lower.ends_with(".localhost") || lower.ends_with(".local") {
            return Err("NZB server host is not allowed".to_string());
        }
    }
    if server.port == 0 {
        return Err("Invalid NZB server port".to_string());
    }
    if server.connections == 0 || server.connections > MAX_NZB_CONNECTIONS {
        return Err(format!(
            "NZB server connections must be between 1 and {MAX_NZB_CONNECTIONS}"
        ));
    }
    Ok(())
}

fn parse_nzb_server_url(url_str: &str) -> Option<NzbServerConfig> {
    let parsed = url::Url::parse(url_str).ok()?;
    let scheme = parsed.scheme();
    if scheme != "news" && scheme != "newss" {
        return None;
    }
    let ssl = scheme == "newss";
    let host = parsed.host_str()?.to_string();
    let port = parsed.port().unwrap_or(if ssl { 563 } else { 119 });

    let user = if parsed.username().is_empty() {
        None
    } else {
        Some(urlencoding::decode(parsed.username()).ok()?.into_owned())
    };

    let pass = parsed
        .password()
        .and_then(|p| urlencoding::decode(p).ok().map(|d| d.into_owned()));

    let path = parsed.path().trim_start_matches('/');
    let connections = path
        .parse::<u32>()
        .unwrap_or(20)
        .clamp(1, MAX_NZB_CONNECTIONS);

    let server = NzbServerConfig {
        host,
        port,
        user,
        pass,
        ssl,
        connections,
    };
    validate_nzb_server(&server).ok()?;
    Some(server)
}

async fn create_session_internal(
    state: AppState,
    key: String,
    method: axum::http::Method,
    query: NzbCreateQuery,
    body: axum::body::Bytes,
) -> Response {
    if let Err(status) = validate_session_key(&key) {
        return (status, "Invalid NZB session key").into_response();
    }
    let config = if let Some(lz) = query.lz {
        if lz.len() > MAX_LZ_PARAM_BYTES {
            return (StatusCode::BAD_REQUEST, "lz payload is too large").into_response();
        }
        let utf16 = match lz_str::decompress_from_encoded_uri_component(&lz) {
            Some(u) => u,
            None => {
                return (StatusCode::BAD_REQUEST, "Failed to decompress lz payload")
                    .into_response();
            }
        };
        if utf16.len() > MAX_LZ_JSON_CHARS {
            return (
                StatusCode::BAD_REQUEST,
                "decompressed lz payload is too large",
            )
                .into_response();
        }
        let json_str = match String::from_utf16(&utf16) {
            Ok(s) => s,
            Err(_) => {
                return (StatusCode::BAD_REQUEST, "Invalid UTF-16 in lz payload").into_response();
            }
        };
        let payload: NzbLzPayload = match serde_json::from_str(&json_str) {
            Ok(p) => p,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    format!("Invalid LZ JSON payload: {}", e),
                )
                    .into_response();
            }
        };

        let nzb_url = match payload.url.or_else(|| payload.urls.first().cloned()) {
            Some(url) => url,
            None => return (StatusCode::BAD_REQUEST, "No NZB URL provided").into_response(),
        };

        let mut servers = Vec::new();
        for s_url in payload.servers {
            if let Some(cfg) = parse_nzb_server_url(&s_url) {
                servers.push(cfg);
            } else {
                return (
                    StatusCode::BAD_REQUEST,
                    format!("Invalid server URL: {}", s_url),
                )
                    .into_response();
            }
        }

        NzbConfig { nzb_url, servers }
    } else {
        if body.is_empty() {
            return (StatusCode::BAD_REQUEST, "Missing NZB create payload").into_response();
        }
        let payload: CreateNzbBody = match serde_json::from_slice(&body) {
            Ok(p) => p,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    format!("Invalid JSON payload: {}", e),
                )
                    .into_response();
            }
        };

        NzbConfig {
            nzb_url: payload.nzb_url.clone(),
            servers: payload
                .servers
                .into_iter()
                .map(|s| NzbServerConfig {
                    host: s.host,
                    port: s.port,
                    user: s.user,
                    pass: s.pass,
                    ssl: s.ssl,
                    connections: s.connections,
                })
                .collect(),
        }
    };

    for server in &config.servers {
        if let Err(reason) = validate_nzb_server(server) {
            return (StatusCode::BAD_REQUEST, reason).into_response();
        }
    }

    // 2. Fetch NZB content with SSRF protection and size cap.
    const MAX_NZB_BYTES: usize = 25 * 1024 * 1024;
    let parsed_nzb_url = match url::Url::parse(&config.nzb_url) {
        Ok(url) => url,
        Err(_) => return (StatusCode::BAD_REQUEST, "Invalid NZB URL").into_response(),
    };
    let (resp, _) = match net_security::safe_fetch_with_redirects(
        reqwest::Method::GET,
        parsed_nzb_url,
        reqwest::header::HeaderMap::new(),
        DEFAULT_REQUEST_TIMEOUT,
        DEFAULT_MAX_REDIRECTS,
    )
    .await
    {
        Ok(pair) => pair,
        Err(err) => return (err.status, err.message).into_response(),
    };
    if !resp.status().is_success() {
        return (
            StatusCode::BAD_GATEWAY,
            format!("NZB upstream returned {}", resp.status()),
        )
            .into_response();
    }
    let bytes = match net_security::read_body_limited(resp, MAX_NZB_BYTES).await {
        Ok(b) => b,
        Err(err) => return (err.status, err.message).into_response(),
    };
    let nzb_content = String::from_utf8_lossy(&bytes).into_owned();

    // 3. Create Session
    let session = match NzbSession::new(key.clone(), config, nzb_content).await {
        Ok(sess) => sess,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to parse NZB: {}", e),
            )
                .into_response();
        }
    };

    let first_file_subject = session.nzb.files.first().map(|f| f.subject.clone());

    const NZB_SESSION_TTL: std::time::Duration = std::time::Duration::from_secs(2 * 60 * 60);
    const MAX_NZB_SESSIONS: usize = 64;
    state
        .nzb_sessions
        .retain(|_, session| session.created.elapsed() < NZB_SESSION_TTL);
    while state.nzb_sessions.len() >= MAX_NZB_SESSIONS {
        let Some(oldest_key) = state
            .nzb_sessions
            .iter()
            .min_by_key(|entry| entry.value().created)
            .map(|entry| entry.key().clone())
        else {
            break;
        };
        state.nzb_sessions.remove(&oldest_key);
    }

    state.nzb_sessions.insert(key.clone(), session);
    tracing::info!("Created NZB session {}", key);

    // 4. Redirect if GET, otherwise return JSON response
    if method == axum::http::Method::GET
        && let Some(subject) = first_file_subject
    {
        return Redirect::temporary(&format!(
            "./stream/{}/{}",
            urlencoding::encode(&key),
            urlencoding::encode(&subject)
        ))
        .into_response();
    }

    Json(CreateResponse { key }).into_response()
}

async fn stream_nzb_file(
    State(state): State<AppState>,
    Path((key, file)): Path<(String, String)>,
) -> Result<Response, StatusCode> {
    if let Some(session) = state.nzb_sessions.get(&key) {
        match session.stream_file(&file) {
            Ok(stream) => {
                let reader_stream = tokio_util::io::ReaderStream::new(stream);
                return Response::builder()
                    .header(
                        "transferMode.dlna.org",
                        crate::routes::compat::DLNA_TRANSFER_MODE,
                    )
                    .header(
                        "contentFeatures.dlna.org",
                        crate::routes::compat::DLNA_CONTENT_FEATURES,
                    )
                    .body(axum::body::Body::from_stream(reader_stream))
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR);
            }
            Err(e) => {
                tracing::error!(
                    "Failed to find/open file {} in session {}: {}",
                    file,
                    key,
                    e
                );
                return Err(StatusCode::NOT_FOUND);
            }
        }
    }

    Err(StatusCode::NOT_FOUND)
}

#[derive(Deserialize)]
struct NzbStreamQuery {
    key: String,
}

async fn stream_nzb_query(
    State(state): State<AppState>,
    Query(query): Query<NzbStreamQuery>,
) -> Result<Response, StatusCode> {
    let session = state
        .nzb_sessions
        .get(&query.key)
        .ok_or(StatusCode::NOT_FOUND)?;
    let Some(first_file) = session.nzb.files.first() else {
        return Err(StatusCode::NOT_FOUND);
    };
    Ok(Redirect::temporary(&format!(
        "./stream/{}/{}",
        urlencoding::encode(&query.key),
        urlencoding::encode(&first_file.subject)
    ))
    .into_response())
}
