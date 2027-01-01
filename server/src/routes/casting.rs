use crate::net_security;
use crate::state::AppState;
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use futures_util::Stream;
use serde::Deserialize;
use serde_json::json;
use std::pin::Pin;
use std::process::Stdio;
use std::task::{Context, Poll};
use tokio::process::Command;
use tokio_util::io::ReaderStream;

/// Keeps the transcode concurrency permit and (for external media) the pinned
/// media proxy alive for as long as FFmpeg's stdout stream is being served.
struct CastStream<S> {
    inner: S,
    _permit: tokio::sync::OwnedSemaphorePermit,
    _pinned_proxy: Option<crate::pinned_proxy::PinnedHttpProxy>,
}

impl<S: Stream + Unpin> Stream for CastStream<S> {
    type Item = S::Item;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.inner).poll_next(cx)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

#[derive(Debug, Deserialize)]
pub struct TranscodeParams {
    pub video: String,
    pub time: Option<f64>,
    #[serde(rename = "audioTrack")]
    pub _audio_track: Option<usize>,
    pub fmp4: Option<String>,
    pub _subtitles: Option<String>,
    #[serde(rename = "subtitlesDelay")]
    pub _subtitles_delay: Option<f64>,
}

#[derive(Debug, Deserialize)]
pub struct PlayerParams {
    pub source: Option<String>,
    pub paused: Option<String>,
    pub time: Option<f64>,
    pub volume: Option<f32>,
    pub stop: Option<String>,
    #[serde(rename = "audioTrack")]
    pub audio_track: Option<usize>,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(list_devices))
        .route("/transcode", get(transcode))
        .route("/convert", get(transcode))
        .route("/{devID}", get(get_device))
        .route("/{devID}/player", get(player_control).post(player_control))
}

pub async fn list_devices(
    axum::extract::State(state): axum::extract::State<AppState>,
) -> impl IntoResponse {
    let devices = state.devices.read().await;
    Json(devices.clone())
}

pub async fn get_device(Path(dev_id): Path<String>) -> impl IntoResponse {
    (
        StatusCode::NOT_FOUND,
        format!("Device {} not found", dev_id),
    )
        .into_response()
}

pub async fn transcode(
    State(state): State<AppState>,
    Query(params): Query<TranscodeParams>,
) -> Response {
    let (video_url, pinned_addrs) =
        match net_security::validate_media_input_url(&params.video, &state.base_url).await {
            Ok(validated) => validated,
            Err(err) => return (err.status, err.message).into_response(),
        };
    let video_url = video_url.to_string();
    let pinned_proxy = if pinned_addrs.is_empty() {
        None
    } else {
        let host = url::Url::parse(&video_url)
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned));
        let port = url::Url::parse(&video_url)
            .ok()
            .and_then(|url| url.port_or_known_default())
            .unwrap_or(80);
        let Some(host) = host else {
            return (StatusCode::BAD_REQUEST, "Invalid media URL host").into_response();
        };
        match crate::pinned_proxy::PinnedHttpProxy::start(&host, port, pinned_addrs.clone()) {
            Ok(proxy) => Some(proxy),
            Err(error) => {
                tracing::error!(%error, "Failed to start pinned media proxy");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Failed to prepare pinned media connection",
                )
                    .into_response();
            }
        }
    };
    let offset = params.time.unwrap_or(0.0);
    if !offset.is_finite() || offset < 0.0 || offset > 30.0 * 24.0 * 3600.0 {
        return (StatusCode::BAD_REQUEST, "Invalid transcode start time").into_response();
    }
    let is_fmp4 = params.fmp4.is_some();

    static TRANSCODE_SLOTS: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    let slots = TRANSCODE_SLOTS.get_or_init(|| std::sync::Arc::new(tokio::sync::Semaphore::new(4)));
    let Ok(permit) = slots.clone().try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "Too many concurrent transcode sessions",
        )
            .into_response();
    };

    let mut args = vec![
        "-nostdin".to_string(),
        "-protocol_whitelist".to_string(),
        "http,https,tcp,tls,crypto".to_string(),
    ];
    if let Some(proxy) = &pinned_proxy {
        args.push("-http_proxy".to_string());
        args.push(proxy.url().to_string());
    }
    args.extend([
        "-copyts".to_string(),
        "-ss".to_string(),
        offset.to_string(),
        "-i".to_string(),
        video_url,
    ]);

    args.extend(vec![
        "-c:v".to_string(),
        "libx264".to_string(),
        "-preset".to_string(),
        "ultrafast".to_string(),
        "-tune".to_string(),
        "zerolatency".to_string(),
        "-pix_fmt".to_string(),
        "yuv420p".to_string(),
        "-c:a".to_string(),
        "aac".to_string(),
        "-ac".to_string(),
        "2".to_string(),
        "-threads".to_string(),
        "0".to_string(),
    ]);

    if is_fmp4 {
        args.extend(vec![
            "-movflags".to_string(),
            "frag_keyframe+empty_moov".to_string(),
            "-f".to_string(),
            "mp4".to_string(),
        ]);
    } else {
        args.extend(vec!["-f".to_string(), "matroska".to_string()]);
    }

    args.push("pipe:1".to_string());

    let mut cmd = Command::new(crate::ffmpeg_setup::ffmpeg_binary());
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.kill_on_drop(true)
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to spawn ffmpeg: {}", e),
            )
                .into_response();
        }
    };

    let Some(stdout) = child.stdout.take() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to open ffmpeg stdout",
        )
            .into_response();
    };
    let stream = CastStream {
        inner: ReaderStream::new(net_security::ChildStdoutReader::new(child, stdout)),
        _permit: permit,
        _pinned_proxy: pinned_proxy,
    };

    let content_type = if is_fmp4 {
        "video/mp4"
    } else {
        "video/x-matroska"
    };

    Response::builder()
        .header(header::CONTENT_TYPE, content_type)
        .header("transferMode.dlna.org", "Streaming")
        .header(
            "contentFeatures.dlna.org",
            "DLNA.ORG_OP=01;DLNA.ORG_CI=1;DLNA.ORG_FLAGS=01300000000000000000000000000000",
        )
        .body(axum::body::Body::from_stream(stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

pub async fn player_control(
    method: axum::http::Method,
    Path(dev_id): Path<String>,
    Query(query_params): Query<PlayerParams>,
    body: Option<Json<PlayerParams>>,
) -> impl IntoResponse {
    let params = if method == axum::http::Method::POST {
        body.map(|Json(b)| b).unwrap_or(query_params)
    } else {
        query_params
    };

    let response_json = json!({
        "deviceId": dev_id,
        "status": "not_implemented",
        "params": {
            "source": params.source,
            "paused": params.paused,
            "time": params.time,
            "volume": params.volume,
            "stop": params.stop,
            "audio_track": params.audio_track
        }
    });

    Json(response_json)
}
