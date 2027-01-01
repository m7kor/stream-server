#[test]
fn embedded_server_enforces_token_and_same_origin_on_real_router() -> anyhow::Result<()> {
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
