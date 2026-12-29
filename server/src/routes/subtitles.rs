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
    get_subtitles_ext(State(state), Path((info_hash, file_idx, "vtt".to_owned()))).await
}

pub async fn get_subtitles_ext(
    State(state): State<AppState>,
    Path((info_hash, file_idx, ext)): Path<(String, usize, String)>,
) -> Response {
    let ext = ext.trim_start_matches('.').to_ascii_lowercase();
    if !matches!(ext.as_str(), "vtt" | "srt" | "ass" | "ssa") {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            format!("Unsupported subtitle extension: {ext}"),
        )
            .into_response();
    }
    let info_hash = info_hash.to_ascii_lowercase();
    if let Some(engine) = state.stream_engine().get_engine(&info_hash).await {
        // Check if this is an embedded subtitle track ID (>= 1000)
        // For embedded subs, file_idx is actually the ID from find_subtitle_tracks
        // We need to find the main video file index for extraction
        if file_idx >= 1000 {
            let files = engine.handle.get_files().await;
            if let Some((main_file_idx, _)) = files.iter().enumerate().max_by_key(|(_, f)| f.length)
            {
                let track_id = file_idx;
                match engine
                    .extract_embedded_subtitle(main_file_idx, track_id)
                    .await
                {
                    Ok(content) => {
                        return Response::builder()
                            .header("content-type", "text/vtt; charset=utf-8")
                            .header("x-content-type-options", "nosniff")
                            .body(axum::body::Body::from(content))
                            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
                    }
                    Err(e) => {
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("Extraction failed: {e}"),
                        )
                            .into_response();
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
                if let Some(response) = subtitle_proxy_response(&ext, &content, 0) {
                    return response;
                }
            }
        }
    }
    Response::builder()
        .status(404)
        .body(axum::body::Body::empty())
        .unwrap_or_else(|_| StatusCode::NOT_FOUND.into_response())
}

/// Pure, read-only discovery of external sidecar subtitle files belonging to
/// a specific episode inside a torrent pack. Does NOT mutate piece priorities
/// or spawn `ffprobe`.
pub async fn sidecar_subtitles(
    State(state): State<AppState>,
    Path((info_hash, file_idx)): Path<(String, usize)>,
) -> impl IntoResponse {
    if !crate::net_security::is_valid_info_hash(&info_hash) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Invalid infoHash", "subtitles": [] })),
        );
    }
    let info_hash = info_hash.to_ascii_lowercase();
    let Some(engine) = state.stream_engine().get_engine(&info_hash).await else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Engine not found", "subtitles": [] })),
        );
    };
    let files = engine
        .handle
        .get_files()
        .await
        .into_iter()
        .map(|f| f.name)
        .collect::<Vec<_>>();
    let matches = match_sidecar_subtitles(&files, file_idx);
    let subtitles: Vec<serde_json::Value> = matches
        .into_iter()
        .map(|item| {
            let route_ext = match item.ext.as_str() {
                "ass" => "ass",
                "ssa" => "ssa",
                _ => "vtt",
            };
            json!({
                "id": format!("sidecar:{info_hash}:{}", item.file_idx),
                "fileIdx": item.file_idx,
                "name": item.display_name,
                "lang": item.lang,
                "url": format!("/{info_hash}/{}/subtitles.{route_ext}", item.file_idx),
            })
        })
        .collect();
    (StatusCode::OK, Json(json!({ "subtitles": subtitles })))
}

#[derive(Debug, PartialEq, Eq)]
struct SidecarMatch {
    file_idx: usize,
    display_name: String,
    lang: Option<String>,
    ext: String,
}

fn match_sidecar_subtitles(files: &[String], video_file_idx: usize) -> Vec<SidecarMatch> {
    const MAX_SIDECARS: usize = 50;
    const SIDECAR_EXTS: &[&str] = &["srt", "vtt", "ass", "ssa"];

    let Some(video_path) = files.get(video_file_idx) else {
        return Vec::new();
    };
    let normalized_video = video_path.replace('\\', "/");
    let (video_dir, video_file_name) = normalized_video
        .rsplit_once('/')
        .unwrap_or(("", normalized_video.as_str()));
    let video_stem = video_file_name
        .rsplit_once('.')
        .map_or(video_file_name, |(stem, _)| stem)
        .to_ascii_lowercase();
    if video_stem.is_empty() {
        return Vec::new();
    }

    let mut matches = Vec::new();
    for (idx, raw_sub) in files.iter().enumerate() {
        if idx == video_file_idx {
            continue;
        }
        let normalized_sub = raw_sub.replace('\\', "/");
        let (sub_dir, sub_file_name) = normalized_sub
            .rsplit_once('/')
            .unwrap_or(("", normalized_sub.as_str()));
        let Some((sub_stem_raw, ext_raw)) = sub_file_name.rsplit_once('.') else {
            continue;
        };
        let ext = ext_raw.to_ascii_lowercase();
        if !SIDECAR_EXTS.contains(&ext.as_str()) {
            continue;
        }
        let sub_stem = sub_stem_raw.to_ascii_lowercase();

        let same_dir = sub_dir.eq_ignore_ascii_case(video_dir);
        let in_subs_subdir = {
            let prefix = if video_dir.is_empty() {
                String::new()
            } else {
                format!("{video_dir}/")
            };
            let rel = sub_dir
                .strip_prefix(&prefix)
                .unwrap_or(sub_dir)
                .to_ascii_lowercase();
            same_dir
                || rel == "subs"
                || rel == "subtitles"
                || rel == format!("subs/{video_stem}")
                || rel == format!("subtitles/{video_stem}")
        };
        if !in_subs_subdir {
            continue;
        }

        let in_episode_folder = {
            let sub_dir_lower = sub_dir.to_ascii_lowercase();
            sub_dir_lower.ends_with(&format!("/{video_stem}"))
                || sub_dir_lower == format!("subs/{video_stem}")
                || sub_dir_lower == format!("subtitles/{video_stem}")
        };
        let stem_matches = sub_stem == video_stem
            || sub_stem.strip_prefix(&video_stem).is_some_and(|rest| {
                matches!(rest.chars().next(), Some('.' | '_' | '-' | ' ' | '[' | '('))
            });
        if !stem_matches && !in_episode_folder {
            continue;
        }

        let lang_hint = if stem_matches {
            sub_stem_raw.get(video_stem.len()..).unwrap_or(sub_stem_raw)
        } else {
            sub_stem_raw
        };
        let lang = infer_subtitle_language(lang_hint)
            .or_else(|| infer_subtitle_language(sub_stem_raw))
            .map(ToOwned::to_owned);
        matches.push(SidecarMatch {
            file_idx: idx,
            display_name: sub_file_name.to_owned(),
            lang,
            ext,
        });
    }

    matches.sort_by(|a, b| {
        let rank = |lang: Option<&str>| match lang {
            Some("ara") => 0,
            Some("eng") => 1,
            Some(_) => 2,
            None => 3,
        };
        rank(a.lang.as_deref())
            .cmp(&rank(b.lang.as_deref()))
            .then_with(|| {
                a.display_name
                    .to_ascii_lowercase()
                    .cmp(&b.display_name.to_ascii_lowercase())
            })
    });
    matches.truncate(MAX_SIDECARS);
    matches
}

fn infer_subtitle_language(raw: &str) -> Option<&'static str> {
    for token in raw
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|tok| !tok.is_empty())
    {
        let code = match token.to_ascii_lowercase().as_str() {
            "ar" | "ara" | "arabic" => Some("ara"),
            "en" | "eng" | "english" => Some("eng"),
            "fr" | "fra" | "fre" | "french" => Some("fre"),
            "es" | "spa" | "spanish" => Some("spa"),
            "de" | "deu" | "ger" | "german" => Some("ger"),
            "it" | "ita" | "italian" => Some("ita"),
            "pt" | "por" | "portuguese" => Some("por"),
            "ru" | "rus" | "russian" => Some("rus"),
            "ja" | "jpn" | "japanese" => Some("jpn"),
            "ko" | "kor" | "korean" => Some("kor"),
            "zh" | "zho" | "chi" | "chinese" | "chs" | "cht" => Some("zho"),
            "tr" | "tur" | "turkish" => Some("tur"),
            "fa" | "fas" | "per" | "persian" | "farsi" => Some("fas"),
            "he" | "heb" | "hebrew" => Some("heb"),
            "hi" | "hin" | "hindi" => Some("hin"),
            "nl" | "nld" | "dut" | "dutch" => Some("nld"),
            "pl" | "pol" | "polish" => Some("pol"),
            _ => None,
        };
        if code.is_some() {
            return code;
        }
    }
    None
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

    #[test]
    fn sidecar_matcher_picks_only_matching_episode_subtitles_and_infers_lang() {
        let files = vec![
            "Show/S01/Ep01.mp4".to_owned(),
            "Show/S01/Ep01.ar.ass".to_owned(),
            "Show/S01/Subs/Ep01/English.srt".to_owned(),
            "Show/S01/Ep02.ar.srt".to_owned(),
            "Show/S01/Ep010.srt".to_owned(),
            "Show/S01/Ep01.nfo".to_owned(),
        ];
        let matched = super::match_sidecar_subtitles(&files, 0);
        assert_eq!(matched.len(), 2);
        assert_eq!(matched[0].file_idx, 1);
        assert_eq!(matched[0].lang.as_deref(), Some("ara"));
        assert_eq!(matched[0].ext, "ass");
        assert_eq!(matched[1].file_idx, 2);
        assert_eq!(matched[1].lang.as_deref(), Some("eng"));
    }
}
