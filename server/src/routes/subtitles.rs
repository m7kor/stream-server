use crate::net_security::{self, DEFAULT_MAX_REDIRECTS, DEFAULT_REQUEST_TIMEOUT};
use crate::state::AppState;
use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use enginefs::backend::{SubtitleTrack, TorrentHandle};
use serde_json::json;
use tokio::io::AsyncReadExt;

#[derive(serde::Deserialize)]
pub struct OpensubHashQuery {
    #[serde(rename = "videoUrl")]
    pub video_url: Option<String>,
}

pub async fn opensub_hash(
    State(state): State<AppState>,
    Query(query): Query<OpensubHashQuery>,
) -> impl IntoResponse {
    let url = query.video_url.unwrap_or_default();

    // Heuristic: URL like /:infoHash/:fileIdx/...
    let parts: Vec<&str> = url.split('/').collect();
    let mut info_hash = None;
    let mut file_idx = None;

    for (i, part) in parts.iter().enumerate() {
        if part.len() == 40 && hex::decode(part).is_ok() {
            info_hash = Some(part.to_ascii_lowercase());
            if i + 1 < parts.len() {
                // Strip query string if present (e.g., "0?tr=..." -> "0")
                let file_part = parts[i + 1].split('?').next().unwrap_or("");
                if let Ok(idx) = file_part.parse::<usize>() {
                    file_idx = Some(idx);
                }
            }
            break;
        }
    }

    if let (Some(info_hash), Some(file_idx)) = (info_hash, file_idx)
        && let Some(engine) = state.stream_engine().get_engine(&info_hash).await
    {
        match engine.get_opensub_hash(file_idx).await {
            Ok(hash) => {
                let size = engine
                    .handle
                    .get_files()
                    .await
                    .get(file_idx)
                    .map(|file| file.length)
                    .unwrap_or(0);
                return Json(json!({ "error": null, "result": { "hash": hash, "size": size } }));
            }
            Err(e) => return Json(json!({ "error": e.to_string(), "result": null })),
        }
    }

    Json(json!({ "error": "Could not identify file from URL", "result": null }))
}

pub async fn opensub_hash_path(
    State(state): State<AppState>,
    Path((info_hash, file_idx)): Path<(String, usize)>,
) -> impl IntoResponse {
    let info_hash = info_hash.to_lowercase();
    if let Some(engine) = state.stream_engine().get_engine(&info_hash).await {
        match engine.get_opensub_hash(file_idx).await {
            Ok(hash) => {
                let size = engine
                    .handle
                    .get_files()
                    .await
                    .get(file_idx)
                    .map(|file| file.length)
                    .unwrap_or(0);
                return Json(json!({ "error": null, "result": { "hash": hash, "size": size } }));
            }
            Err(e) => return Json(json!({ "error": e.to_string(), "result": null })),
        }
    }
    Json(json!({ "error": "Engine not found", "result": null }))
}

#[derive(serde::Deserialize)]
pub struct SubtitlesTracksQuery {
    #[serde(rename = "subsUrl")]
    pub subs_url: Option<String>,
}

pub async fn subtitles_tracks(
    State(state): State<AppState>,
    Query(query): Query<SubtitlesTracksQuery>,
) -> impl IntoResponse {
    let url = query.subs_url.unwrap_or_default();
    let mut info_hash = None;

    for part in url.split('/') {
        if part.len() == 40 && hex::decode(part).is_ok() {
            info_hash = Some(part.to_ascii_lowercase());
            break;
        }
    }

    if let Some(info_hash) = info_hash
        && let Some(engine) = state.stream_engine().get_engine(&info_hash).await
    {
        let tracks: Vec<SubtitleTrack> = engine.find_subtitle_tracks().await;

        let result: Vec<serde_json::Value> = tracks
            .into_iter()
            .map(|t| {
                json!({
                    "id": t.id,
                    "lang": "Unknown",
                    "label": t.name,
                    "url": format!("/{}/{}/subtitles.vtt", info_hash, t.id)
                })
            })
            .collect();

        return Json(json!({ "error": null, "result": result }));
    }

    Json(json!({ "error": null, "result": [] }))
}

pub async fn get_subtitles_vtt(
    State(state): State<AppState>,
    Path((info_hash, file_idx)): Path<(String, usize)>,
) -> Response {
    if let Some(engine) = state.stream_engine().get_engine(&info_hash).await {
        // Check if this is an embedded subtitle track ID (>= 1000)
        // For embedded subs, file_idx is actually the ID from find_subtitle_tracks
        // We need to find the main video file index for extraction
        if file_idx >= 1000 {
            // Find the main video file (largest file)
            let files = engine.handle.get_files().await;
            if let Some((main_file_idx, _)) = files.iter().enumerate().max_by_key(|(_, f)| f.length)
            {
                // Determine track ID (offset by 1000)
                let track_id = file_idx;

                match engine
                    .extract_embedded_subtitle(main_file_idx, track_id)
                    .await
                {
                    Ok(content) => {
                        // FFmpeg output is already VTT, but let's run it through our parser
                        // to ensure consistent styling if needed, or just return as is.
                        // For now, return as is since ffmpeg does a decent job.
                        return Response::builder()
                            .header("content-type", "text/vtt")
                            .body(axum::body::Body::from(content))
                            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
                    }
                    Err(e) => {
                        return Response::builder()
                            .status(500)
                            .body(axum::body::Body::from(format!("Extraction failed: {}", e)))
                            .unwrap();
                    }
                }
            }
        }

        // Regular external file handling (capped to prevent OOM on video indices)
        if let Some(file) = engine.get_file(file_idx, 0, 0).await {
            const MAX_SUBTITLE_BYTES: u64 = 10 * 1024 * 1024;
            let mut bytes = Vec::new();
            if file
                .take(MAX_SUBTITLE_BYTES + 1)
                .read_to_end(&mut bytes)
                .await
                .is_ok()
                && (bytes.len() as u64) <= MAX_SUBTITLE_BYTES
            {
                let content = String::from_utf8_lossy(&bytes);
                let vtt_content = enginefs::subtitles::convert_to_vtt(&content);

                return Response::builder()
                    .header("content-type", "text/vtt")
                    .body(axum::body::Body::from(vtt_content))
                    .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
            }
        }
    }
    Response::builder()
        .status(404)
        .body(axum::body::Body::empty())
        .unwrap_or_else(|_| StatusCode::NOT_FOUND.into_response())
}

#[derive(serde::Deserialize)]
pub struct ProxySubtitlesQuery {
    pub from: Option<String>,
    pub offset: Option<i64>,
}

pub async fn proxy_subtitles_vtt(Query(query): Query<ProxySubtitlesQuery>) -> Response {
    proxy_subtitles_response("vtt", query).await
}

pub async fn proxy_subtitles_ext(
    Path(ext): Path<String>,
    Query(query): Query<ProxySubtitlesQuery>,
) -> Response {
    proxy_subtitles_response(&ext, query).await
}

async fn proxy_subtitles_response(ext: &str, query: ProxySubtitlesQuery) -> Response {
    const MAX_SUBTITLE_BYTES: usize = 10 * 1024 * 1024;
    let from_url = match query.from {
        Some(url) => url,
        None => {
            return (StatusCode::BAD_REQUEST, "Missing 'from' parameter").into_response();
        }
    };
    let parsed_url = match url::Url::parse(&from_url) {
        Ok(url) => url,
        Err(_) => return (StatusCode::BAD_REQUEST, "Invalid subtitle URL").into_response(),
    };

    let (resp, _) = match net_security::safe_fetch_with_redirects(
        reqwest::Method::GET,
        parsed_url,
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
            format!("Subtitle upstream returned {}", resp.status()),
        )
            .into_response();
    }

    let bytes = match net_security::read_body_limited(resp, MAX_SUBTITLE_BYTES).await {
        Ok(b) => b,
        Err(err) => return (err.status, err.message).into_response(),
    };
    let content = String::from_utf8_lossy(&bytes).into_owned();

    let offset = query.offset.unwrap_or(0);
    let ext = ext.trim_start_matches('.').to_ascii_lowercase();
    match subtitle_proxy_response(&ext, &content, offset) {
        Some(response) => response,
        None => (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            format!("Unsupported subtitle extension: {ext}"),
        )
            .into_response(),
    }
}

fn subtitle_proxy_response(ext: &str, content: &str, offset: i64) -> Option<Response> {
    let ext = ext.trim_start_matches('.').to_ascii_lowercase();
    let (content_type, body) = match ext.as_str() {
        "vtt" => {
            let vtt_content = enginefs::subtitles::convert_to_vtt(content);
            (
                "text/vtt; charset=utf-8",
                apply_subtitle_offset(&vtt_content, offset),
            )
        }
        "srt" => (
            "application/x-subrip; charset=utf-8",
            apply_subtitle_offset(content, offset),
        ),
        "ass" | "ssa" => ("text/x-ssa; charset=utf-8", content.to_owned()),
        _ => return None,
    };
    Some(
        Response::builder()
            .header("content-type", content_type)
            .header("x-content-type-options", "nosniff")
            .body(axum::body::Body::from(body))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
    )
}

fn apply_subtitle_offset(content: &str, offset_ms: i64) -> String {
    if offset_ms == 0 {
        return content.to_string();
    }

    static TIMESTAMP_RE: std::sync::OnceLock<Option<regex::Regex>> = std::sync::OnceLock::new();
    let Some(regex) = TIMESTAMP_RE
        .get_or_init(|| regex::Regex::new(r"(\d{2}):(\d{2}):(\d{2})([,.])(\d{3})").ok())
        .as_ref()
    else {
        return content.to_string();
    };

    regex
        .replace_all(content, |caps: &regex::Captures| {
            let hours = caps[1].parse::<i64>().unwrap_or(0);
            let minutes = caps[2].parse::<i64>().unwrap_or(0);
            let seconds = caps[3].parse::<i64>().unwrap_or(0);
            let millis = caps[5].parse::<i64>().unwrap_or(0);
            let total = hours
                .saturating_mul(3_600_000)
                .saturating_add(minutes.saturating_mul(60_000))
                .saturating_add(seconds.saturating_mul(1_000))
                .saturating_add(millis)
                .saturating_add(offset_ms)
                .max(0);
            let h = total / 3_600_000;
            let m = (total % 3_600_000) / 60_000;
            let s = (total % 60_000) / 1_000;
            let ms = total % 1_000;
            format!("{h:02}:{m:02}:{s:02}{}{ms:03}", &caps[4])
        })
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::subtitle_proxy_response;
    use axum::http::header;

    #[test]
    fn subtitle_proxy_supports_vtt_srt_ass_and_ssa() {
        let vtt = subtitle_proxy_response("vtt", "1\n00:00:01,000 --> 00:00:02,000\nHi\n", 0)
            .expect("vtt supported");
        assert_eq!(
            vtt.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/vtt; charset=utf-8"
        );
        assert_eq!(
            vtt.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );

        let srt = subtitle_proxy_response("srt", "1\n00:00:01,000 --> 00:00:02,000\nHi\n", 0)
            .expect("srt supported");
        assert_eq!(
            srt.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/x-subrip; charset=utf-8"
        );

        let ass = subtitle_proxy_response("ass", "[Script Info]\nTitle: test\n", 0)
            .expect("ass supported");
        assert_eq!(
            ass.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/x-ssa; charset=utf-8"
        );

        let ssa = subtitle_proxy_response(".SSA", "[Script Info]\nTitle: test\n", 0)
            .expect("ssa supported");
        assert_eq!(
            ssa.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/x-ssa; charset=utf-8"
        );

        assert!(subtitle_proxy_response("exe", "nope", 0).is_none());
    }
}
