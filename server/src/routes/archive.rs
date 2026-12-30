use crate::archives::ArchiveSession;
use crate::net_security::{self, DEFAULT_MAX_REDIRECTS};
use crate::routes::compat;
use crate::state::AppState;
use axum::{
    Json, Router,
    body::Body,
    extract::{Path, Query, State},
    http::{Method, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
    routing::get,
};
use enginefs::backend::TorrentHandle;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio_util::io::ReaderStream;
use uuid::Uuid;

#[derive(Serialize)]
struct CreateResponse {
    key: String,
}

#[derive(Deserialize)]
struct StreamParams {
    key: String,
    file: Option<String>,
}

#[derive(Deserialize)]
struct CreateQuery {
    lz: Option<String>,
}

#[derive(Debug)]
struct ArchiveCreateRequest {
    urls: Vec<String>,
    file_idx: Option<usize>,
    file_must_include: Vec<String>,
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
        .route("/stream", get(stream_content_query))
        .route("/stream/{key}", get(stream_redirection))
        .route("/stream/{key}/{*file}", get(stream_content_path))
}

const MAX_ARCHIVE_DOWNLOAD_BYTES: u64 = 512 * 1024 * 1024;
const ARCHIVE_DOWNLOAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
const MAX_LZ_PARAM_BYTES: usize = 256 * 1024;
const MAX_LZ_JSON_CHARS: usize = 2 * 1024 * 1024;
const MAX_SESSION_KEY_LEN: usize = 256;

fn validate_session_key(key: &str) -> Result<(), StatusCode> {
    if key.is_empty()
        || key.len() > MAX_SESSION_KEY_LEN
        || key.starts_with("torrent:")
        || key.starts_with("local:")
        || key.contains('/')
        || key.contains('\\')
        || key.chars().any(|c| c.is_control())
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(())
}

async fn resolve_path(
    raw_url: &str,
) -> Result<(PathBuf, Option<std::sync::Arc<tempfile::NamedTempFile>>), StatusCode> {
    let parsed = url::Url::parse(raw_url).map_err(|_| StatusCode::BAD_REQUEST)?;
    if !net_security::is_allowed_http_scheme(&parsed) {
        return Err(StatusCode::BAD_REQUEST);
    }

    let log_url = net_security::redacted_url_for_log(&parsed);
    tracing::info!("Downloading archive from URL: {}", log_url);
    let (response, _) = net_security::safe_fetch_with_redirects(
        reqwest::Method::GET,
        parsed.clone(),
        reqwest::header::HeaderMap::new(),
        ARCHIVE_DOWNLOAD_TIMEOUT,
        DEFAULT_MAX_REDIRECTS,
    )
    .await
    .map_err(|err| {
        tracing::error!("Rejected/failed archive fetch {}: {}", log_url, err);
        err.status
    })?;

    if !response.status().is_success() {
        tracing::error!("URL {} returned status {}", log_url, response.status());
        return Err(StatusCode::NOT_FOUND);
    }
    if let Some(len) = response.content_length()
        && len > MAX_ARCHIVE_DOWNLOAD_BYTES
    {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }

    let temp_file = tempfile::NamedTempFile::new().map_err(|e| {
        tracing::error!("Failed to create temp file: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    let path = temp_file.path().to_path_buf();
    let std_file = temp_file.reopen().map_err(|e| {
        tracing::error!("Failed to reopen temp file: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    let mut async_file = tokio::fs::File::from_std(std_file);

    use futures_util::StreamExt;
    use tokio::io::AsyncWriteExt;
    let mut content = response.bytes_stream();
    let mut written: u64 = 0;
    while let Some(chunk) = content.next().await {
        let chunk = chunk.map_err(|e| {
            tracing::error!("Download stream error: {}", e);
            StatusCode::BAD_GATEWAY
        })?;
        written = written.saturating_add(chunk.len() as u64);
        if written > MAX_ARCHIVE_DOWNLOAD_BYTES {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        async_file.write_all(&chunk).await.map_err(|e| {
            tracing::error!("Failed to write to temp file: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    }
    async_file.flush().await.map_err(|e| {
        tracing::error!("Failed to flush temp file: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    tracing::info!(
        "Downloaded {} bytes from {} to {:?}",
        written,
        log_url,
        path
    );
    Ok((path, Some(std::sync::Arc::new(temp_file))))
}

fn parse_create_request(
    lz: Option<String>,
    body: &axum::body::Bytes,
) -> Result<ArchiveCreateRequest, String> {
    let value = if let Some(lz) = lz {
        if lz.len() > MAX_LZ_PARAM_BYTES {
            return Err("lz payload is too large".to_string());
        }
        let utf16 = lz_str::decompress_from_encoded_uri_component(&lz)
            .ok_or_else(|| "Failed to decompress lz payload".to_string())?;
        if utf16.len() > MAX_LZ_JSON_CHARS {
            return Err("decompressed lz payload is too large".to_string());
        }
        let json =
            String::from_utf16(&utf16).map_err(|_| "Invalid UTF-16 in lz payload".to_string())?;
        serde_json::from_str::<serde_json::Value>(&json)
            .map_err(|err| format!("Invalid lz JSON payload: {err}"))?
    } else if body.is_empty() {
        return Err("Missing archive create payload".to_string());
    } else {
        serde_json::from_slice::<serde_json::Value>(body)
            .map_err(|err| format!("Invalid JSON payload: {err}"))?
    };

    archive_request_from_value(&value)
}

fn archive_request_from_value(value: &serde_json::Value) -> Result<ArchiveCreateRequest, String> {
    if let Some(items) = value.as_array() {
        let urls = items
            .iter()
            .filter_map(|item| {
                item.get("url")
                    .and_then(|url| url.as_str())
                    .or_else(|| item.as_str())
                    .map(str::to_string)
            })
            .collect::<Vec<_>>();
        return Ok(ArchiveCreateRequest {
            urls,
            file_idx: None,
            file_must_include: Vec::new(),
        });
    }

    let Some(obj) = value.as_object() else {
        return Err("Archive create payload must be an object or array".to_string());
    };

    let urls = obj
        .get("urls")
        .and_then(|urls| urls.as_array())
        .map(|urls| {
            urls.iter()
                .filter_map(archive_url_from_value)
                .collect::<Vec<_>>()
        })
        .or_else(|| {
            obj.get("url")
                .and_then(|url| url.as_str())
                .map(|url| vec![url.to_string()])
        })
        .unwrap_or_default();

    let file_idx = obj
        .get("fileIdx")
        .and_then(|idx| idx.as_u64())
        .map(|idx| idx as usize);
    let file_must_include = obj
        .get("fileMustInclude")
        .and_then(|filters| filters.as_array())
        .map(|filters| {
            filters
                .iter()
                .filter_map(|filter| filter.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    Ok(ArchiveCreateRequest {
        urls,
        file_idx,
        file_must_include,
    })
}

fn archive_url_from_value(value: &serde_json::Value) -> Option<String> {
    value.as_str().map(str::to_string).or_else(|| {
        value
            .as_array()
            .and_then(|parts| parts.first())
            .and_then(|url| url.as_str())
            .map(str::to_string)
    })
}

async fn select_archive_file(
    state: &AppState,
    path: &std::path::Path,
    request: &ArchiveCreateRequest,
) -> Result<Option<String>, StatusCode> {
    let settings = state.settings.read().await;
    let cache_config = crate::archives::CacheConfig {
        cache_dir: Some(std::path::PathBuf::from(&settings.cache_root)),
        _cache_size: settings.cache_size as u64,
    };
    drop(settings);

    let reader = crate::archives::get_archive_reader_with_config(path, cache_config)
        .await
        .map_err(|err| {
            tracing::error!(path = %path.display(), error = %err, "failed to create archive reader");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    let entries = reader.list_files().await.map_err(|err| {
        tracing::error!(path = %path.display(), error = %err, "failed to list archive files");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    let files = entries
        .iter()
        .filter(|entry| !entry.is_dir)
        .enumerate()
        .map(|(index, entry)| compat::FileCandidate {
            index,
            name: entry.path.clone(),
            length: entry.size,
        })
        .collect::<Vec<_>>();

    if files.is_empty() {
        return Ok(None);
    }

    let requested_idx = request
        .file_idx
        .map(|idx| idx.to_string())
        .unwrap_or_else(|| "-1".to_string());
    let selected_idx = compat::resolve_file_idx(&requested_idx, &files, &request.file_must_include)
        .map_err(|err| {
            tracing::warn!(error = %err, "failed to resolve archive file");
            StatusCode::NOT_FOUND
        })?;
    Ok(files
        .into_iter()
        .find(|file| file.index == selected_idx)
        .map(|file| file.name))
}

async fn create_session_auto(
    State(state): State<AppState>,
    method: Method,
    Query(query): Query<CreateQuery>,
    body: axum::body::Bytes,
) -> Response {
    let key = Uuid::new_v4().to_string();
    create_session_internal(state, key, method, query, body).await
}

async fn create_session_with_key(
    State(state): State<AppState>,
    Path(key): Path<String>,
    method: Method,
    Query(query): Query<CreateQuery>,
    body: axum::body::Bytes,
) -> Response {
    create_session_internal(state, key, method, query, body).await
}

async fn create_session_internal(
    state: AppState,
    key: String,
    method: Method,
    query: CreateQuery,
    body: axum::body::Bytes,
) -> Response {
    if let Err(status) = validate_session_key(&key) {
        return (status, "Invalid archive session key").into_response();
    }
    let payload = match parse_create_request(query.lz, &body) {
        Ok(payload) => payload,
        Err(err) => return (StatusCode::BAD_REQUEST, err).into_response(),
    };

    if payload.urls.len() > 1 {
        tracing::warn!(
            key = %key,
            url_count = payload.urls.len(),
            "multi-volume archive compatibility requested but not implemented"
        );
        return (
            StatusCode::NOT_IMPLEMENTED,
            "Multi-volume archive streaming is not implemented",
        )
            .into_response();
    }

    let Some(url) = payload.urls.first() else {
        return (StatusCode::BAD_REQUEST, "No archive URL provided").into_response();
    };

    let (path, temp_file) = match resolve_path(url).await {
        Ok(pair) => pair,
        Err(status) => return (status, "Failed to resolve archive URL").into_response(),
    };

    let selected_file = match select_archive_file(&state, &path, &payload).await {
        Ok(file) => file,
        Err(status) => return (status, "Failed to select archive file").into_response(),
    };

    const ARCHIVE_SESSION_TTL: std::time::Duration = std::time::Duration::from_secs(2 * 60 * 60);
    const MAX_ARCHIVE_SESSIONS: usize = 64;
    state
        .archive_cache
        .retain(|_, session| session.created.elapsed() < ARCHIVE_SESSION_TTL);
    while state.archive_cache.len() >= MAX_ARCHIVE_SESSIONS {
        let Some(oldest_key) = state
            .archive_cache
            .iter()
            .min_by_key(|entry| entry.value().created)
            .map(|entry| entry.key().clone())
        else {
            break;
        };
        state.archive_cache.remove(&oldest_key);
    }

    state.archive_cache.insert(
        key.clone(),
        ArchiveSession {
            path,
            selected_file: selected_file.clone(),
            created: std::time::Instant::now(),
            _temp_file: temp_file,
        },
    );

    if method == Method::GET
        && let Some(file) = selected_file
    {
        return Redirect::temporary(&format!(
            "./stream/{}/{}",
            urlencoding::encode(&key),
            encode_path_segments(&file)
        ))
        .into_response();
    }

    Json(CreateResponse { key }).into_response()
}

async fn stream_content_query(
    State(state): State<AppState>,
    headers: header::HeaderMap,
    Query(params): Query<StreamParams>,
) -> Result<Response, StatusCode> {
    let file = if let Some(file) = params.file {
        file
    } else if params.key.starts_with("local:") || params.key.starts_with("torrent:") {
        return Err(StatusCode::BAD_REQUEST);
    } else {
        let session = state
            .archive_cache
            .get(&params.key)
            .ok_or(StatusCode::NOT_FOUND)?;
        session.selected_file.clone().ok_or(StatusCode::NOT_FOUND)?
    };
    stream_file(&state, &params.key, &file, &headers).await
}

async fn stream_content_path(
    State(state): State<AppState>,
    headers: header::HeaderMap,
    Path((key, file)): Path<(String, String)>,
) -> Result<Response, StatusCode> {
    stream_file(&state, &key, &file, &headers).await
}

async fn stream_redirection(
    State(state): State<AppState>,
    Path(key): Path<String>,
) -> Result<Response, StatusCode> {
    let session = state.archive_cache.get(&key).ok_or(StatusCode::NOT_FOUND)?;
    if let Some(file) = &session.selected_file {
        Ok(Redirect::temporary(&format!(
            "./{}/{}",
            urlencoding::encode(&key),
            encode_path_segments(file)
        ))
        .into_response())
    } else {
        Err(StatusCode::NOT_FOUND)
    }
}

fn encode_path_segments(path: &str) -> String {
    path.split('/')
        .map(|segment| urlencoding::encode(segment).into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

// New implementation of stream_file
async fn stream_file(
    state: &AppState,
    key: &str,
    file_path_in_archive: &str,
    headers: &header::HeaderMap,
) -> Result<Response, StatusCode> {
    // 1. Determine Input Source
    let archive_reader: Box<dyn crate::archives::ArchiveReader> = if key.starts_with("torrent:") {
        // Format: torrent:<info_hash>/path/to/archive
        let parts: Vec<&str> = key.splitn(3, '/').collect();
        if parts.len() < 2 {
            return Err(StatusCode::BAD_REQUEST);
        }
        let Some(hash_part) = parts[0].strip_prefix("torrent:") else {
            return Err(StatusCode::BAD_REQUEST);
        };
        if !net_security::is_valid_info_hash(hash_part) {
            return Err(StatusCode::BAD_REQUEST);
        }
        // The path part inside the torrent:
        let archive_internal_path = parts.iter().skip(1).copied().collect::<Vec<_>>().join("/");

        let engine = &state.engine;
        // EngineFS uses string info_hash

        if let Some(engine_instance) = engine.get_engine(hash_part).await {
            // engine_instance is Arc<Engine<H>>
            // We need to find the file inside this engine.
            // Engine has `handle`.
            let handle = &engine_instance.handle;

            // handle is `H: TorrentHandle`.
            let stats = handle.stats().await;
            let files = stats.files;

            // Find index
            if let Some(idx) = files.iter().position(|f| f.name == archive_internal_path) {
                // get_file_reader(idx, offset, priority)
                let reader = handle
                    .get_file_reader(
                        idx,
                        0,
                        7,
                        None,
                        enginefs::backend::priorities::PlaybackIntent::DirectInitial,
                    )
                    .await // 7 = high priority
                    .map_err(|e| {
                        tracing::error!("Failed to get file stream: {}", e);
                        StatusCode::INTERNAL_SERVER_ERROR
                    })?;

                // Define Wrapper to bridge enginefs::backend::FileStreamTrait to AsyncSeekableReader
                // FileStreamTrait requires AsyncRead + AsyncSeek + Unpin + Send
                // AsyncSeekableReader requires AsyncRead + AsyncSeek + Unpin + Send + Sync
                // Wait, FileStreamTrait is Send?
                // Checking libtorrent.rs: returns Result<Box<dyn FileStreamTrait>>.
                // We need to wrap it.

                struct BackendStreamWrapper(Box<dyn enginefs::backend::FileStreamTrait>);
                // Safety: We assume FileStreamTrait is Send. LibtorrentFileStream is Send.
                // But generic trait object?
                // enginefs definition: trait FileStreamTrait: AsyncRead + AsyncSeek + Unpin + Send {}
                // So wrapper is Send.
                // Is it Sync? Box<...> is Sync if dyn Trait + Sync.
                // If not Sync, we can't implement AsyncSeekableReader if it requires Sync.
                // server/src/archives/mod.rs: pub trait AsyncSeekableReader: ... + Sync {}
                // We need Sync.
                // LibtorrentFileStream contains Arc<RwLock<...>> which is Sync.
                // BUT Type alias is Box<dyn FileStreamTrait>.
                // If the trait doesn't enforce Sync, we can't guarantee it.
                // However, we can wrap it in a Mutex? No, that's heavy.
                // Or we can just implement UnsafeSync wrapper if we are sure?
                // Or better: Change AsyncSeekableReader to NOT require Sync?
                // sevenz bridge requires Send (for moving to thread). Does it require Sync?
                // It takes `Box<dyn AsyncSeekableReader>`.
                // Bridge moves it to async task (spawn).
                // Async task is Send.
                // So reader must be Send. Sync is only needed if accessed from multiple threads concurrently.
                // We don't do that.
                // So I should REMOVE Sync from AsyncSeekableReader in `mod.rs`.

                // For now, let's wrap and unsafe impl Sync if needed, OR fix mod.rs.
                // Fixing mod.rs is cleaner. I will do that in next step.
                // But for now, let's assume valid.

                // Wrapper impls
                impl tokio::io::AsyncRead for BackendStreamWrapper {
                    fn poll_read(
                        mut self: std::pin::Pin<&mut Self>,
                        cx: &mut std::task::Context<'_>,
                        buf: &mut tokio::io::ReadBuf<'_>,
                    ) -> std::task::Poll<std::io::Result<()>> {
                        std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
                    }
                }
                impl tokio::io::AsyncSeek for BackendStreamWrapper {
                    fn start_seek(
                        mut self: std::pin::Pin<&mut Self>,
                        position: std::io::SeekFrom,
                    ) -> std::io::Result<()> {
                        std::pin::Pin::new(&mut self.0).start_seek(position)
                    }
                    fn poll_complete(
                        mut self: std::pin::Pin<&mut Self>,
                        cx: &mut std::task::Context<'_>,
                    ) -> std::task::Poll<std::io::Result<u64>> {
                        std::pin::Pin::new(&mut self.0).poll_complete(cx)
                    }
                }
                // If we need Sync and trait doesn't provide it, we are stuck unless we relax requirement or wrap in Mutex.
                // Mutex provides Sync. Use tokio::sync::Mutex? No, AsyncRead needs &mut.
                // std::sync::Mutex? Blocks.
                // Let's modify `AsyncSeekableReader` to NOT require Sync.

                let wrapped_reader = Box::new(BackendStreamWrapper(reader));

                // We need to ensure wrapped_reader is `AsyncSeekableReader`.
                // Ideally `ArchiveReader` accepts `Box<dyn AsyncSeekableReader>`.

                crate::archives::get_archive_reader_from_stream(
                    wrapped_reader,
                    &archive_internal_path,
                )
                .map_err(|e| {
                    tracing::error!("Failed to create stream reader: {}", e);
                    StatusCode::INTERNAL_SERVER_ERROR
                })?
            } else {
                return Err(StatusCode::NOT_FOUND);
            }
        } else {
            return Err(StatusCode::NOT_FOUND);
        }
    } else {
        // Local Session
        // Build cache config from app state settings
        let settings = state.settings.read().await;
        let cache_config = crate::archives::CacheConfig {
            cache_dir: Some(std::path::PathBuf::from(&settings.cache_root)),
            _cache_size: settings.cache_size as u64,
        };
        drop(settings);

        let path = if let Some(archive_key) = key.strip_prefix("local:") {
            // Local add-on archives are resolved only through paths registered by
            // the scanner, never from arbitrary client-supplied filesystem paths.
            let archives = state
                .local_index
                .archives
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            archives
                .get(archive_key)
                .map(PathBuf::from)
                .ok_or(StatusCode::NOT_FOUND)?
        } else {
            let session_map = state.archive_cache.clone();
            let session = session_map.get(key).ok_or(StatusCode::NOT_FOUND)?;
            session.path.clone()
        };
        crate::archives::get_archive_reader_with_config(&path, cache_config)
            .await
            .map_err(|e| {
                tracing::error!("Failed to create reader for {:?}: {}", path, e);
                StatusCode::INTERNAL_SERVER_ERROR
            })?
    };

    // 2. Open Entry
    let mut reader = archive_reader
        .open_file(file_path_in_archive)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;

    // 3. Determine Content Length
    let file_size = reader
        .seek(tokio::io::SeekFrom::End(0))
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    reader
        .seek(tokio::io::SeekFrom::Start(0))
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    // 4. Handle Range Requests
    let mut start = 0;
    let mut end = file_size.saturating_sub(1);
    let mut is_partial = false;

    if let Some(range_header) = headers.get(header::RANGE).and_then(|h| h.to_str().ok())
        && let Some(parsed) = parse_range(range_header, file_size)
    {
        start = parsed.0;
        end = parsed.1;
        is_partial = true;
    }

    // Seek to start
    reader
        .seek(tokio::io::SeekFrom::Start(start))
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let len = if file_size == 0 {
        0
    } else {
        end.saturating_sub(start).saturating_add(1)
    };

    // Limit reader
    let limited_reader = reader.take(len);

    // Convert to Body stream
    let stream = ReaderStream::new(limited_reader);
    let body = Body::from_stream(stream);

    // 5. Build Response
    let mime = mime_guess::from_path(file_path_in_archive).first_or_octet_stream();
    let mut builder = Response::builder()
        .header(header::CONTENT_TYPE, mime.as_ref())
        .header(header::ACCEPT_RANGES, "bytes")
        .header("transferMode.dlna.org", compat::DLNA_TRANSFER_MODE)
        .header("contentFeatures.dlna.org", compat::DLNA_CONTENT_FEATURES)
        .header(header::CONTENT_LENGTH, len);

    if is_partial {
        builder = builder.status(StatusCode::PARTIAL_CONTENT).header(
            header::CONTENT_RANGE,
            format!("bytes {}-{}/{}", start, end, file_size),
        );
    } else {
        builder = builder.status(StatusCode::OK);
    }

    builder
        .body(body)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

fn parse_range(header: &str, size: u64) -> Option<(u64, u64)> {
    if size == 0 {
        return None;
    }
    let prefix = "bytes=";
    if !header.starts_with(prefix) {
        return None;
    }
    let range_str = &header[prefix.len()..];
    let parts: Vec<&str> = range_str.split('-').collect();
    if parts.len() != 2 {
        return None;
    }

    let start_str = parts[0];
    let end_str = parts[1];

    if start_str.is_empty() {
        // Suffix byte range: bytes=-500 (last 500 bytes)
        let suffix: u64 = end_str.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = size.saturating_sub(suffix);
        return Some((start, size - 1));
    }

    let start: u64 = start_str.parse().ok()?;

    let end = if end_str.is_empty() {
        size - 1
    } else {
        end_str.parse().ok()?
    };

    if start > end || start >= size {
        return None;
    }

    Some((start, std::cmp::min(end, size - 1)))
}
