/// The embedded server owns process-wide state (`GLOBAL_STATE`,
/// `ACTIVE_SECURITY`) and fixed torrent listen ports, so tests that start one
/// must not run concurrently inside the same test binary.
static EMBED_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock_embedded_server() -> std::sync::MutexGuard<'static, ()> {
    EMBED_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[test]
fn embedded_server_enforces_token_and_same_origin_on_real_router() -> anyhow::Result<()> {
    let _guard = lock_embedded_server();
    let config_dir = tempfile::tempdir()?;
    let cache_dir = tempfile::tempdir()?;
    let token = "integration-test-token-0123456789abcdef";

    let handle = stream_server::start(stream_server::ServerConfig {
        http_addr: std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
        config_dir: Some(config_dir.path().join("config")),
        cache_dir: Some(cache_dir.path().join("cache")),
        auth_token: Some(token.to_string()),
        ..stream_server::ServerConfig::embedded()
    })?;
    let base = format!("http://{}", handle.http_addr());
    let client = reqwest::blocking::Client::builder().no_proxy().build()?;

    let heartbeat = client.get(format!("{base}/heartbeat")).send()?;
    assert_eq!(heartbeat.status(), reqwest::StatusCode::OK);

    let no_token = client.get(format!("{base}/list")).send()?;
    assert_eq!(no_token.status(), reqwest::StatusCode::UNAUTHORIZED);

    let with_token = client
        .get(format!("{base}/list"))
        .header("x-stremio-token", token)
        .send()?;
    assert_eq!(with_token.status(), reqwest::StatusCode::OK);

    let cross_origin = client
        .get(format!("{base}/list"))
        .header("x-stremio-token", token)
        .header("Origin", "http://127.0.0.1:9999")
        .send()?;
    assert_eq!(cross_origin.status(), reqwest::StatusCode::FORBIDDEN);

    let same_origin = client
        .get(format!("{base}/list"))
        .header("x-stremio-token", token)
        .header("Origin", base.as_str())
        .send()?;
    assert_eq!(same_origin.status(), reqwest::StatusCode::OK);

    handle.shutdown()?;
    handle.join()?;
    Ok(())
}

#[test]
fn starts_and_stops_embedded_server() -> anyhow::Result<()> {
    let _guard = lock_embedded_server();
    let config_dir = tempfile::tempdir()?;
    let cache_dir = tempfile::tempdir()?;

    let handle = stream_server::start(stream_server::ServerConfig {
        // Tests must not compete with a running desktop instance (or another
        // test process) for the production port.
        http_addr: std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
        config_dir: Some(config_dir.path().join("config")),
        cache_dir: Some(cache_dir.path().join("cache")),
        ..stream_server::ServerConfig::default()
    })?;

    let response = reqwest::blocking::get(format!("http://{}/heartbeat", handle.http_addr()))?
        .error_for_status()?;
    let body: serde_json::Value = response.json()?;
    assert_eq!(body["success"], true);

    handle.shutdown()?;
    assert_eq!(
        handle.join()?,
        Some(stream_server::ShutdownSource::External)
    );

    Ok(())
}

#[test]
fn embedded_server_restarts_and_never_persists_its_auth_token() -> anyhow::Result<()> {
    let _guard = lock_embedded_server();
    let config_dir = tempfile::tempdir()?;
    let cache_dir = tempfile::tempdir()?;
    let config_path = config_dir.path().join("config");
    let cache_path = cache_dir.path().join("cache");
    let token = "restart-test-token-0123456789abcdef";
    let client = reqwest::blocking::Client::builder().no_proxy().build()?;

    let mut generations = Vec::new();
    for _ in 0..2 {
        let before = stream_server::state_generation();
        let handle = stream_server::start(stream_server::ServerConfig {
            http_addr: std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
            config_dir: Some(config_path.clone()),
            cache_dir: Some(cache_path.clone()),
            auth_token: Some(token.to_string()),
            ..stream_server::ServerConfig::embedded()
        })?;
        assert!(
            stream_server::state_generation() > before,
            "starting the embedded server must publish a new state generation"
        );

        let base = format!("http://{}", handle.http_addr());
        let heartbeat = client.get(format!("{base}/heartbeat")).send()?;
        assert_eq!(heartbeat.status(), reqwest::StatusCode::OK);

        let unauthorized = client.get(format!("{base}/list")).send()?;
        assert_eq!(unauthorized.status(), reqwest::StatusCode::UNAUTHORIZED);

        let authorized = client
            .get(format!("{base}/list"))
            .header("x-stremio-token", token)
            .send()?;
        assert_eq!(authorized.status(), reqwest::StatusCode::OK);

        handle.shutdown()?;
        assert_eq!(
            handle.join()?,
            Some(stream_server::ShutdownSource::External)
        );
        generations.push(stream_server::state_generation());
    }

    assert!(
        generations[1] > generations[0],
        "restarting the embedded server must publish a new state generation"
    );
    assert!(
        !config_path.join("auth-token").exists(),
        "embedded servers must not persist their per-run token to disk"
    );
    Ok(())
}

#[test]
fn in_process_router_tracks_state_generation_and_enforces_auth() -> anyhow::Result<()> {
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use tower::ServiceExt;

    let _guard = lock_embedded_server();
    let config_dir = tempfile::tempdir()?;
    let cache_dir = tempfile::tempdir()?;
    let token = "in-process-test-token-0123456789abcdef";
    let handle = stream_server::start(stream_server::ServerConfig {
        http_addr: std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
        config_dir: Some(config_dir.path().join("config")),
        cache_dir: Some(cache_dir.path().join("cache")),
        auth_token: Some(token.to_string()),
        ..stream_server::ServerConfig::embedded()
    })?;

    let generation = stream_server::state_generation();
    let state = stream_server::GLOBAL_STATE
        .read()
        .map_err(|_| anyhow::anyhow!("GLOBAL_STATE lock poisoned"))?
        .clone()
        .ok_or_else(|| anyhow::anyhow!("embedded server did not publish GLOBAL_STATE"))?;
    let router = stream_server::build_router(state);
    assert_eq!(stream_server::state_generation(), generation);

    let unauthorized = Request::builder()
        .uri("/list")
        .header(header::HOST, "127.0.0.1:11470")
        .body(Body::empty())?;
    let authorized = Request::builder()
        .uri("/list")
        .header(header::HOST, "127.0.0.1:11470")
        .header("x-stremio-token", token)
        .body(Body::empty())?;

    let runtime = tokio::runtime::Runtime::new()?;
    let response = runtime.block_on(router.clone().oneshot(unauthorized))?;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let response = runtime.block_on(router.clone().oneshot(authorized))?;
    assert_eq!(response.status(), StatusCode::OK);

    // Diagnostics and update handlers are local-only on TCP, but an
    // in-process dispatch has no socket peer; it must still be served once the
    // token guard has accepted the request.
    for path in [
        "/diagnostics/logs",
        "/diagnostics/logs/current?format=json&lines=10",
        "/diagnostics/memory",
        "/update/status",
        "/update/changelog?force=false",
    ] {
        let request = Request::builder()
            .uri(path)
            .header(header::HOST, "127.0.0.1:11470")
            .header("x-stremio-token", token)
            .body(Body::empty())?;
        let response = runtime.block_on(router.clone().oneshot(request))?;
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "in-process request to {path} must succeed"
        );

        let request = Request::builder()
            .uri(path)
            .header(header::HOST, "127.0.0.1:11470")
            .body(Body::empty())?;
        let response = runtime.block_on(router.clone().oneshot(request))?;
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "in-process request to {path} without a token must be rejected"
        );
    }

    handle.shutdown()?;
    handle.join()?;
    assert!(
        stream_server::state_generation() > generation,
        "shutdown must invalidate cached in-process routers"
    );
    Ok(())
}

#[test]
fn embedded_e2e_proxy_subtitles_and_archive_with_mock_upstream() -> anyhow::Result<()> {
    use axum::routing::get;
    use std::io::Write as _;
    use std::sync::Arc;

    let _guard = lock_embedded_server();

    // Build a small ZIP archive in memory for the archive streaming leg.
    let zip_bytes = {
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default();
        writer.start_file("movie.txt", options)?;
        writer.write_all(b"zip-content")?;
        writer.finish()?.into_inner()
    };
    let zip_body = Arc::new(zip_bytes);

    let mock_router = axum::Router::new()
        .route(
            "/master.m3u8",
            get(|| async {
                (
                    [("content-type", "application/vnd.apple.mpegurl")],
                    "#EXTM3U\nseg0.ts\n",
                )
            }),
        )
        .route("/seg0.ts", get(|| async { "SEGDATA" }))
        .route(
            "/sub.srt",
            get(|| async { "1\n00:00:01,000 --> 00:00:02,000\nHello\n" }),
        )
        .route(
            "/test.zip",
            get(move || {
                let body = zip_body.clone();
                async move { body.as_ref().clone() }
            }),
        );

    let runtime = tokio::runtime::Runtime::new()?;
    let mock_addr = runtime.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            let _ = axum::serve(listener, mock_router).await;
        });
        Ok::<_, anyhow::Error>(addr)
    })?;

    let config_dir = tempfile::tempdir()?;
    let cache_dir = tempfile::tempdir()?;
    let token = "e2e-test-token-0123456789abcdef";
    let handle = stream_server::start(stream_server::ServerConfig {
        http_addr: std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
        config_dir: Some(config_dir.path().join("config")),
        cache_dir: Some(cache_dir.path().join("cache")),
        auth_token: Some(token.to_string()),
        ..stream_server::ServerConfig::embedded()
    })?;
    let base = format!("http://{}", handle.http_addr());
    let upstream = format!("http://{mock_addr}");
    let client = reqwest::blocking::Client::builder().no_proxy().build()?;

    // Before allowlisting loopback, the proxy must reject the private target.
    let proxy_playlist_url = format!(
        "{base}/proxy/?d={}",
        urlencoding::encode(&format!("{upstream}/master.m3u8"))
    );
    let blocked = client
        .get(&proxy_playlist_url)
        .header("x-stremio-token", token)
        .send()?;
    assert!(
        blocked.status().is_client_error(),
        "loopback proxy target must be rejected before allowlisting, got {}",
        blocked.status()
    );

    // Allowlist loopback through the real settings API.
    let update = client
        .post(format!("{base}/settings"))
        .header("x-stremio-token", token)
        .json(&serde_json::json!({ "proxyPrivateAllowlist": "127.0.0.1" }))
        .send()?;
    assert_eq!(update.status(), reqwest::StatusCode::OK);
    let update_json: serde_json::Value = update.json()?;
    assert_eq!(update_json["success"], true);

    // 1) Proxy rewrites an HLS playlist and serves the rewritten segment.
    let playlist = client
        .get(&proxy_playlist_url)
        .header("x-stremio-token", token)
        .send()?;
    assert_eq!(playlist.status(), reqwest::StatusCode::OK);
    let playlist_text = playlist.text()?;
    let segment_uri = playlist_text
        .lines()
        .find(|line| line.starts_with("/proxy/"))
        .ok_or_else(|| anyhow::anyhow!("rewritten segment URI missing: {playlist_text}"))?
        .to_string();
    assert!(segment_uri.contains("seg0.ts"));

    let segment = client
        .get(format!("{base}{segment_uri}"))
        .header("x-stremio-token", token)
        .send()?;
    assert_eq!(segment.status(), reqwest::StatusCode::OK);
    assert_eq!(segment.text()?, "SEGDATA");

    // 2) Public subtitle proxy converts SRT -> VTT without a token once the
    // upstream host is allowlisted.
    let subtitle_url = format!(
        "{base}/subtitles.vtt?from={}",
        urlencoding::encode(&format!("{upstream}/sub.srt"))
    );
    let subtitle = client.get(&subtitle_url).send()?;
    assert_eq!(subtitle.status(), reqwest::StatusCode::OK);
    let content_type = subtitle
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert!(content_type.starts_with("text/vtt"), "{content_type}");
    let subtitle_text = subtitle.text()?;
    assert!(subtitle_text.contains("WEBVTT"), "{subtitle_text}");
    assert!(subtitle_text.contains("Hello"), "{subtitle_text}");

    // 3) Archive create + stream from the mock HTTP upstream.
    let create = client
        .post(format!("{base}/zip/create"))
        .header("x-stremio-token", token)
        .json(&serde_json::json!({ "url": format!("{upstream}/test.zip") }))
        .send()?;
    assert_eq!(create.status(), reqwest::StatusCode::OK);
    let create_json: serde_json::Value = create.json()?;
    let key = create_json["key"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("archive key missing: {create_json}"))?
        .to_string();

    let archive_file = client
        .get(format!("{base}/zip/stream/{key}/movie.txt"))
        .header("x-stremio-token", token)
        .send()?;
    assert_eq!(archive_file.status(), reqwest::StatusCode::OK);
    assert_eq!(archive_file.text()?, "zip-content");

    // Clean up global allowlist before the next embedded test starts.
    let reset = client
        .post(format!("{base}/settings"))
        .header("x-stremio-token", token)
        .json(&serde_json::json!({ "proxyPrivateAllowlist": "" }))
        .send()?;
    assert_eq!(reset.status(), reqwest::StatusCode::OK);

    handle.shutdown()?;
    handle.join()?;
    drop(runtime);
    Ok(())
}
