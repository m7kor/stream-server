use anyhow::Context;
use axum::{
    Router,
    extract::{Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Redirect, Response},
    routing::get,
};
use enginefs::EngineFS;
pub use state::AppState;
use std::{
    future::{IntoFuture, pending},
    io::IsTerminal,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tower_http::{
    catch_panic::CatchPanicLayer,
    cors::{AllowOrigin, CorsLayer},
    trace::TraceLayer,
};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

pub const DEFAULT_HTTP_PORT: u16 = 11470;
pub const DEFAULT_HTTPS_PORT: u16 = 12470;

#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
pub static GLOBAL_STATE: once_cell::sync::Lazy<std::sync::RwLock<Option<AppState>>> =
    once_cell::sync::Lazy::new(|| std::sync::RwLock::new(None));

/// Security configuration that was actually used to start the server. In-process
/// routers built via [`build_router`] must enforce the same token as the live
/// HTTP server instead of re-reading the environment and silently dropping it.
static ACTIVE_SECURITY: once_cell::sync::Lazy<std::sync::RwLock<Option<SecurityConfig>>> =
    once_cell::sync::Lazy::new(|| std::sync::RwLock::new(None));

/// Bumped whenever the global server state or active security config changes.
/// Cached in-process routers can compare this generation to avoid serving a
/// router built from an outdated `AppState`/`SecurityConfig`.
static STATE_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Returns the current global state/security generation.
pub fn state_generation() -> u64 {
    STATE_GENERATION.load(std::sync::atomic::Ordering::Acquire)
}

fn bump_state_generation() -> u64 {
    STATE_GENERATION.fetch_add(1, std::sync::atomic::Ordering::AcqRel) + 1
}

const STANDALONE_AUTH_TOKEN_FILE: &str = "auth-token";
const AUTH_TOKEN_MIN_BYTES: usize = 32;

fn is_valid_auth_token(token: &str) -> bool {
    token.len() >= AUTH_TOKEN_MIN_BYTES
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn read_valid_standalone_auth_token(path: &Path) -> Option<String> {
    let existing = std::fs::read_to_string(path).ok()?;
    let trimmed = existing.trim();
    is_valid_auth_token(trimmed).then(|| trimmed.to_owned())
}

/// Loads the persisted standalone token or generates a new 256-bit one and
/// stores it atomically with owner-only permissions on Unix. Standalone
/// servers must always authenticate control/API traffic; embedded clients pass
/// their own per-run token through `ServerConfig::auth_token`.
fn load_or_create_standalone_auth_token(config_dir: &Path) -> anyhow::Result<String> {
    let token_path = config_dir.join(STANDALONE_AUTH_TOKEN_FILE);
    if let Some(token) = read_valid_standalone_auth_token(&token_path) {
        return Ok(token);
    }

    use ring::rand::SecureRandom as _;
    let rng = ring::rand::SystemRandom::new();
    let mut bytes = [0u8; 32];
    rng.fill(&mut bytes)
        .map_err(|_| anyhow::anyhow!("operating-system random source unavailable"))?;
    let token = hex::encode(bytes);

    let temp_path = config_dir.join(format!(
        ".{STANDALONE_AUTH_TOKEN_FILE}.{}.tmp",
        uuid::Uuid::new_v4()
    ));
    {
        use std::io::Write as _;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(&temp_path)?;
        if let Err(error) = file
            .write_all(token.as_bytes())
            .and_then(|()| file.write_all(b"\n"))
            .and_then(|()| file.sync_all())
        {
            let _ = std::fs::remove_file(&temp_path);
            return Err(error.into());
        }
    }

    // Publish atomically. If another process wins the race (or an invalid
    // legacy token occupies the path), prefer whichever valid token is now on
    // disk and only replace a file that fails validation.
    for attempt in 0..2 {
        match std::fs::rename(&temp_path, &token_path) {
            Ok(()) => return Ok(token),
            Err(error) => {
                if let Some(existing) = read_valid_standalone_auth_token(&token_path) {
                    let _ = std::fs::remove_file(&temp_path);
                    return Ok(existing);
                }
                if attempt == 0 {
                    // Windows rename cannot overwrite; drop the invalid file and retry once.
                    let _ = std::fs::remove_file(&token_path);
                    continue;
                }
                let _ = std::fs::remove_file(&temp_path);
                return Err(error.into());
            }
        }
    }
    unreachable!("standalone auth token publication always returns on the final attempt")
}

#[cfg(all(
    feature = "tray",
    any(target_os = "windows", target_os = "macos", target_os = "linux")
))]
pub mod tray;

#[cfg(not(all(
    feature = "tray",
    any(target_os = "windows", target_os = "macos", target_os = "linux")
)))]
pub mod tray {
    #[derive(Default)]
    pub struct TrayStats;
    impl TrayStats {
        pub fn new() -> Self {
            Self
        }
        pub fn update(&self, _down: f64, _up: f64, _peers: u64, _active: usize) {}
        pub fn set_auto_update_enabled(&self, _enabled: bool) {}
        pub fn update_update_status(&self, _label: String, _install_enabled: bool) {}
        pub fn format_update_line(&self) -> String {
            String::new()
        }
    }
}

pub mod jni;

mod archives;
mod cache_cleaner;
mod diagnostics;
mod ffmpeg_setup;
mod local_addon;
mod net_security;
mod peer;
mod pinned_proxy;
mod routes;
mod ssdp;
mod state;
mod tui;
mod updater;
pub mod ytdlp;

pub use ffmpeg_setup::MissingFfmpegError;

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub http_addr: SocketAddr,
    pub https_addr: Option<SocketAddr>,
    pub public_base_url: Option<String>,
    pub config_dir: Option<PathBuf>,
    pub cache_dir: Option<PathBuf>,
    /// Optional directory containing `ffmpeg`/`ffprobe` (`.exe` on Windows).
    /// Applied to both the server helpers and enginefs HLS/subtitle commands.
    /// When unset, `ffmpeg`/`ffprobe` are resolved from `PATH`.
    pub ffmpeg_dir: Option<PathBuf>,
    pub use_tui: bool,
    pub init_logging: bool,
    pub manage_process_globals: bool,
    pub setup_ffmpeg: bool,
    pub listen_for_ctrl_c: bool,
    pub print_startup: bool,
    pub exit_process_on_shutdown_timeout: bool,
    pub enable_update_exit: bool,
    pub enable_cache_cleaner: bool,
    pub enable_memory_sampler: bool,
    pub enable_ssdp_discovery: bool,
    pub enable_background_update_checker: bool,
    pub enable_local_addon_scan: bool,
    pub graceful_shutdown_timeout: Duration,
    /// Shared secret required for control/sensitive endpoints (all endpoints
    /// except `/heartbeat` when `allow_lan` is enabled). Embedded callers
    /// should pass a per-run random token; standalone binaries generate and
    /// persist one in `<config_dir>/auth-token`. Embedded configs never read
    /// `STREMIO_SERVER_AUTH_TOKEN` from the environment.
    pub auth_token: Option<String>,
    /// Explicitly allow non-loopback peers. Ignored unless `auth_token` is set.
    pub allow_lan: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self::embedded()
    }
}

impl ServerConfig {
    /// Hermetic defaults for in-process embedding: loopback only, no process
    /// globals, no logging takeover, no ffmpeg setup, no background network
    /// work, and no implicit environment-derived security settings. Callers
    /// choose `config_dir`/`cache_dir`, an auth token, and the port.
    pub fn embedded() -> Self {
        Self {
            http_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, DEFAULT_HTTP_PORT)),
            https_addr: None,
            public_base_url: None,
            config_dir: None,
            cache_dir: None,
            ffmpeg_dir: None,
            use_tui: false,
            init_logging: false,
            manage_process_globals: false,
            setup_ffmpeg: false,
            listen_for_ctrl_c: false,
            print_startup: false,
            exit_process_on_shutdown_timeout: false,
            enable_update_exit: false,
            enable_cache_cleaner: true,
            enable_memory_sampler: false,
            enable_ssdp_discovery: false,
            enable_background_update_checker: false,
            enable_local_addon_scan: false,
            graceful_shutdown_timeout: Duration::from_secs(3),
            auth_token: None,
            allow_lan: false,
        }
    }

    /// Defaults for the standalone desktop/server binary. This is the only
    /// constructor that reads `STREMIO_SERVER_AUTH_TOKEN` and
    /// `STREMIO_SERVER_ALLOW_LAN` from the process environment.
    pub fn binary_default() -> Self {
        let auth_token = std::env::var("STREMIO_SERVER_AUTH_TOKEN")
            .ok()
            .filter(|t| !t.trim().is_empty());
        let allow_lan = std::env::var("STREMIO_SERVER_ALLOW_LAN")
            .is_ok_and(|v| matches!(v.as_str(), "1" | "true" | "TRUE" | "yes"))
            && auth_token.is_some();
        let bind_ip = if allow_lan {
            Ipv4Addr::UNSPECIFIED
        } else {
            Ipv4Addr::LOCALHOST
        };
        Self {
            http_addr: SocketAddr::from((bind_ip, DEFAULT_HTTP_PORT)),
            https_addr: Some(SocketAddr::from((bind_ip, DEFAULT_HTTPS_PORT))),
            public_base_url: Some(format!("http://127.0.0.1:{DEFAULT_HTTP_PORT}")),
            config_dir: None,
            cache_dir: None,
            ffmpeg_dir: None,
            use_tui: false,
            init_logging: true,
            manage_process_globals: true,
            setup_ffmpeg: true,
            listen_for_ctrl_c: true,
            print_startup: true,
            exit_process_on_shutdown_timeout: true,
            enable_update_exit: true,
            enable_cache_cleaner: true,
            enable_memory_sampler: true,
            enable_ssdp_discovery: true,
            enable_background_update_checker: true,
            enable_local_addon_scan: true,
            graceful_shutdown_timeout: Duration::from_secs(3),
            auth_token,
            allow_lan,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShutdownSource {
    CtrlC,
    Tui,
    External,
}

pub struct ServerHandle {
    http_addr: SocketAddr,
    bound_http_addr: SocketAddr,
    shutdown_tx: tokio::sync::mpsc::Sender<()>,
    join: std::thread::JoinHandle<anyhow::Result<Option<ShutdownSource>>>,
}

impl ServerHandle {
    pub fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    pub fn bound_http_addr(&self) -> SocketAddr {
        self.bound_http_addr
    }

    pub fn shutdown(&self) -> anyhow::Result<()> {
        match self.shutdown_tx.try_send(()) {
            Ok(()) | Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => Ok(()),
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                Err(anyhow::anyhow!("server is already stopped"))
            }
        }
    }

    pub fn join(self) -> anyhow::Result<Option<ShutdownSource>> {
        self.join
            .join()
            .map_err(|_| anyhow::anyhow!("server thread panicked"))?
    }
}

pub fn start(cfg: ServerConfig) -> anyhow::Result<ServerHandle> {
    let (shutdown_tx, shutdown_rx) = tokio::sync::mpsc::channel(1);
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let thread_cfg = cfg.clone();

    let join = std::thread::Builder::new()
        .name("stream-server".to_string())
        .spawn(move || {
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(run(thread_cfg, shutdown_rx, Some(ready_tx)))
        })?;

    let bound_http_addr = match ready_rx.blocking_recv() {
        Ok(addr) => addr,
        Err(_) => {
            return match join.join() {
                Ok(result) => match result {
                    Ok(_) => Err(anyhow::anyhow!("server exited before reporting ready")),
                    Err(err) => Err(err),
                },
                Err(_) => Err(anyhow::anyhow!(
                    "server thread panicked before reporting ready"
                )),
            };
        }
    };

    Ok(ServerHandle {
        http_addr: connectable_addr(bound_http_addr),
        bound_http_addr,
        shutdown_tx,
        join,
    })
}

pub async fn run(
    cfg: ServerConfig,
    external_shutdown_rx: tokio::sync::mpsc::Receiver<()>,
    ready_tx: Option<tokio::sync::oneshot::Sender<SocketAddr>>,
) -> anyhow::Result<Option<ShutdownSource>> {
    run_inner(cfg, external_shutdown_rx, None, ready_tx).await
}

pub async fn run_with_tray_stats(
    cfg: ServerConfig,
    external_shutdown_rx: tokio::sync::mpsc::Receiver<()>,
    tray_stats: Arc<tray::TrayStats>,
    ready_tx: Option<tokio::sync::oneshot::Sender<SocketAddr>>,
) -> anyhow::Result<Option<ShutdownSource>> {
    run_inner(cfg, external_shutdown_rx, Some(tray_stats), ready_tx).await
}

async fn run_inner(
    mut cfg: ServerConfig,
    mut external_shutdown_rx: tokio::sync::mpsc::Receiver<()>,
    tray_stats: Option<Arc<tray::TrayStats>>,
    ready_tx: Option<tokio::sync::oneshot::Sender<SocketAddr>>,
) -> anyhow::Result<Option<ShutdownSource>> {
    let listener = tokio::net::TcpListener::bind(cfg.http_addr)
        .await
        .with_context(|| format!("failed to bind HTTP listener on {}", cfg.http_addr))?;
    let bound_http_addr = listener.local_addr()?;
    let public_http_addr = connectable_addr(bound_http_addr);
    let base_url = cfg
        .public_base_url
        .clone()
        .unwrap_or_else(|| format!("http://{}", public_http_addr));

    let (tui_log_layer, tui_rx) = if cfg.use_tui {
        let (tx, rx) = crossbeam_channel::bounded(1000);
        (Some(tui::log_layer::TuiLogLayer::new(tx)), Some(rx))
    } else {
        (None, None)
    };

    let config_dir = match cfg.config_dir.clone() {
        Some(path) => path,
        None => dirs::config_dir()
            .ok_or_else(|| anyhow::anyhow!("Could not find config directory"))?
            .join("stremio-server"),
    };
    let cache_dir = match cfg.cache_dir.clone() {
        Some(path) => path,
        None => dirs::cache_dir()
            .ok_or_else(|| anyhow::anyhow!("Could not find cache directory"))?
            .join("stremio-server"),
    };
    let log_dir = config_dir.join("logs");

    tokio::fs::create_dir_all(&config_dir).await?;
    tokio::fs::create_dir_all(&cache_dir).await?;
    tokio::fs::create_dir_all(&log_dir).await?;

    // Standalone binaries always enforce a token. Embedded clients provide
    // their own per-run token via ServerConfig, while standalone invocations
    // persist a generated token in the config directory for API clients.
    if cfg.auth_token.is_none() && cfg.manage_process_globals {
        let token = load_or_create_standalone_auth_token(&config_dir)
            .context("failed to initialize standalone auth token")?;
        tracing::info!(
            token_file = %config_dir.join(STANDALONE_AUTH_TOKEN_FILE).display(),
            "standalone auth token loaded; protected routes require X-Stremio-Token"
        );
        if cfg.print_startup {
            println!(
                "Auth token file: {}",
                config_dir.join(STANDALONE_AUTH_TOKEN_FILE).display()
            );
        }
        cfg.auth_token = Some(token);
    }

    diagnostics::logging::init_process_start();
    if cfg.manage_process_globals {
        diagnostics::logging::install_panic_hook();
    }

    let mut startup_log_paths = None;
    if cfg.init_logging {
        let log_writers = diagnostics::logging::open_log_writers(&log_dir)?;
        let human_log_path = log_writers.human_path.clone();
        let archive_log_path = log_writers.archive_path.clone();
        let json_log_path = log_writers.json_path.clone();
        let human_writer = log_writers.human_writer;
        let archive_writer = log_writers.archive_writer;
        let json_writer = log_writers.json_writer;
        let guards = log_writers.guards;

        // Default log directives, applied WITHOUT any environment variable. The
        // application code lives in the `stream_server` lib crate (targets
        // `stream_server::*`); `server` covers the thin `server` bin
        // (src/main.rs). Both must be listed or the lib rename silently filters
        // out every log line. `RUST_LOG` only overrides this when it is set to a
        // non-empty value; an unset or blank `RUST_LOG` keeps the default below.
        const DEFAULT_LOG_FILTER: &str =
            "server=info,stream_server=info,tower_http=info,enginefs=info";
        let log_filter = std::env::var("RUST_LOG")
            .ok()
            .filter(|directives| !directives.trim().is_empty())
            .map(tracing_subscriber::EnvFilter::new)
            .unwrap_or_else(|| tracing_subscriber::EnvFilter::new(DEFAULT_LOG_FILTER));
        let registry = tracing_subscriber::registry().with(log_filter);
        let human_file_layer = tracing_subscriber::fmt::layer()
            .with_writer(human_writer)
            .with_ansi(false);
        let archive_file_layer = tracing_subscriber::fmt::layer()
            .with_writer(archive_writer)
            .with_ansi(false);
        let json_file_layer = tracing_subscriber::fmt::layer()
            .json()
            .with_writer(json_writer)
            .with_ansi(false);

        let init_result = if let Some(layer) = tui_log_layer {
            registry
                .with(human_file_layer)
                .with(archive_file_layer)
                .with(json_file_layer)
                .with(layer)
                .try_init()
        } else if std::io::stdout().is_terminal() {
            registry
                .with(human_file_layer)
                .with(archive_file_layer)
                .with(json_file_layer)
                .with(tracing_subscriber::fmt::layer())
                .try_init()
        } else {
            registry
                .with(human_file_layer)
                .with(archive_file_layer)
                .with(json_file_layer)
                .try_init()
        };

        if init_result.is_ok() {
            diagnostics::logging::store_log_guards(guards);
            startup_log_paths = Some((human_log_path, archive_log_path, json_log_path));
        }
    }

    if let Some(dir) = cfg.ffmpeg_dir.as_deref() {
        ffmpeg_setup::set_managed_ffmpeg_dir(dir);
    }
    if cfg.setup_ffmpeg
        && let Err(e) = ffmpeg_setup::setup_ffmpeg().await
    {
        tracing::error!("FFmpeg setup failed: {}", e);
        return Err(e).context("FFmpeg setup failed");
    }

    tracing::info!("Config Dir: {:?}", config_dir);
    tracing::info!("Cache/Download Dir: {:?}", cache_dir);
    tracing::info!("Log Dir: {:?}", log_dir);
    if cfg.manage_process_globals {
        diagnostics::logging::install_native_crash_handler(&log_dir);
    }
    if let Some((human_log_path, archive_log_path, json_log_path)) = startup_log_paths {
        diagnostics::logging::log_startup_context(
            &config_dir,
            &cache_dir,
            &log_dir,
            &human_log_path,
            &archive_log_path,
            &json_log_path,
        );
    }

    // yt-dlp is only needed for YouTube trailers, but downloading it while a
    // hover preview waits is very visible. Warming it here off the startup path
    // means the first trailer usually finds it already installed, and a failure
    // only costs the trailer rather than the server.
    {
        let config_dir = config_dir.clone();
        tokio::spawn(async move {
            if let Err(error) = ytdlp::resolve(&config_dir).await {
                tracing::warn!(%error, "could not prepare yt-dlp; YouTube trailers will be unavailable");
            }
        });
    }

    let default_settings = routes::system::ServerSettings {
        cache_root: cache_dir.to_string_lossy().to_string(),
        ..routes::system::ServerSettings::default()
    };

    let settings = AppState::load_settings(&config_dir, &default_settings);
    net_security::set_private_host_allowlist(&settings.proxy_private_allowlist);
    let settings_arc = Arc::new(tokio::sync::RwLock::new(settings.clone()));
    let settings_path = config_dir.join("settings.json");
    let tracker_storage = Arc::new(state::TrackerStorageBridge::new(
        settings_arc.clone(),
        settings_path.clone(),
    ));

    let backend_config = enginefs::backend::BackendConfig {
        cache: enginefs::backend::priorities::EngineCacheConfig {
            size: settings.cache_size as u64,
            enabled: true,
        },
        growler: enginefs::backend::Growler::default(),
        peer_search: enginefs::backend::PeerSearch {
            min: settings.bt_min_peers_for_stable,
            ..Default::default()
        },
        swarm_cap: enginefs::backend::SwarmCap::default(),
        speed_profile: enginefs::backend::TorrentSpeedProfile {
            bt_download_speed_hard_limit: settings.bt_download_speed_hard_limit,
            bt_download_speed_soft_limit: settings.bt_download_speed_soft_limit,
            bt_handshake_timeout: settings.bt_handshake_timeout,
            bt_max_connections: settings.bt_max_connections,
            bt_min_peers_for_stable: settings.bt_min_peers_for_stable,
            bt_request_timeout: settings.bt_request_timeout,
        },
        privacy: enginefs::backend::TorrentPrivacyConfig {
            bt_enable_dht: settings.bt_enable_dht,
            bt_enable_pex: settings.bt_enable_pex,
            bt_enable_lsd: settings.bt_enable_lsd,
            bt_encryption_mode: settings.bt_encryption_mode,
            bt_anonymous_mode: settings.bt_anonymous_mode,
            bt_allow_multiple_connections_per_ip: settings.bt_allow_multiple_connections_per_ip,
            bt_listen_interfaces: settings.bt_listen_interfaces.clone(),
            bt_outgoing_interfaces: settings.bt_outgoing_interfaces.clone(),
            bt_outgoing_port: settings.bt_outgoing_port,
            bt_num_outgoing_ports: settings.bt_num_outgoing_ports,
            bt_proxy_type: settings.bt_proxy_type,
            bt_proxy_host: settings.bt_proxy_host.clone(),
            bt_proxy_port: settings.bt_proxy_port,
            bt_proxy_username: settings.bt_proxy_username.clone(),
            bt_proxy_password: settings.bt_proxy_password.clone(),
            bt_proxy_hostnames: settings.bt_proxy_hostnames,
            bt_proxy_peer_connections: settings.bt_proxy_peer_connections,
            bt_proxy_tracker_connections: settings.bt_proxy_tracker_connections,
            bt_proxy_send_host_in_connect: settings.bt_proxy_send_host_in_connect,
            bt_validate_https_trackers: settings.bt_validate_https_trackers,
            bt_ssrf_mitigation: settings.bt_ssrf_mitigation,
        },
    };

    let effective_cache_dir = {
        let configured = PathBuf::from(settings.cache_root.trim());
        if !settings.cache_root.trim().is_empty() && configured != cache_dir {
            match std::fs::create_dir_all(&configured) {
                Ok(()) => configured,
                Err(err) => {
                    tracing::warn!(
                        path = %configured.display(),
                        error = %err,
                        "Configured cacheRoot is not usable; falling back to default cache dir"
                    );
                    cache_dir.clone()
                }
            }
        } else {
            cache_dir.clone()
        }
    };

    let (download_engine, download_engine_disk_backed) = match EngineFS::new_disk_backed(
        effective_cache_dir.clone(),
        backend_config.clone(),
        Some(tracker_storage.clone()),
    )
    .await
    {
        Ok(download_engine_fs) => (Arc::new(download_engine_fs), true),
        Err(err) => {
            tracing::warn!(
                error = %err,
                "Disk-backed download engine unavailable at startup; download=1 will use memory-only mode"
            );
            let engine_fs = EngineFS::new_with_storage(
                effective_cache_dir.clone(),
                backend_config,
                Some(tracker_storage),
            )
            .await?;
            (Arc::new(engine_fs), false)
        }
    };
    let engine = download_engine.clone();

    let mut state = AppState::new_with_shared_settings_log_dir_and_download_engine(
        engine,
        download_engine,
        download_engine_disk_backed,
        settings_arc.clone(),
        config_dir.clone(),
        log_dir.clone(),
    );
    state.base_url = base_url.clone();
    state.http_addr = public_http_addr;
    state.update_install_exit_enabled = cfg.enable_update_exit;

    #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
    {
        if let Ok(mut guard) = GLOBAL_STATE.write() {
            *guard = Some(state.clone());
        }
        bump_state_generation();
    }

    let mut background_tasks = Vec::new();
    if cfg.enable_cache_cleaner {
        background_tasks.push(cache_cleaner::start(Arc::new(state.clone())));
    }
    if cfg.enable_memory_sampler {
        background_tasks.push(diagnostics::start_memory_sampler(state.clone()));
    }
    {
        let cleanup_state = state.clone();
        background_tasks.push(diagnostics::logging::spawn_logged(
            "session-reaper",
            async move {
                loop {
                    tokio::time::sleep(crate::state::SESSION_CLEANUP_INTERVAL).await;
                    let removed = cleanup_state.prune_expired_sessions();
                    if removed > 0 {
                        tracing::debug!(removed, "pruned expired archive/NZB sessions");
                    }
                }
            },
        ));
    }
    if cfg.enable_background_update_checker {
        background_tasks.push(
            state
                .updater
                .clone()
                .spawn_background_checker(state.clone()),
        );
    }
    if cfg.enable_ssdp_discovery {
        background_tasks.push(diagnostics::logging::spawn_logged(
            "ssdp-discovery",
            crate::ssdp::start_discovery(state.devices.clone()),
        ));
    }

    if let Some(stats) = tray_stats {
        let engine_clone = state.engine.clone();
        let download_engine_clone = state.download_engine.clone();
        let updater_clone = state.updater.clone();
        let settings_clone = state.settings.clone();
        background_tasks.push(diagnostics::logging::spawn_logged(
            "tray-stats",
            async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    let mut all_stats = engine_clone.get_all_statistics().await;
                    let download_stats = download_engine_clone.get_all_statistics().await;
                    for (hash, stats) in download_stats {
                        all_stats.insert(hash, stats);
                    }

                    let mut total_down = 0.0;
                    let mut total_up = 0.0;
                    let mut total_peers = 0u64;
                    let active = all_stats.len();

                    for (_, s) in all_stats {
                        total_down += s.download_speed;
                        total_up += s.upload_speed;
                        total_peers += s.peers;
                    }

                    stats.update(total_down, total_up, total_peers, active);

                    let settings = settings_clone.read().await.clone();
                    stats.set_auto_update_enabled(settings.auto_update_enabled);
                    let update_status = updater_clone.status(settings.update_channel).await;
                    let install_enabled = matches!(
                        update_status.state,
                        crate::updater::state::UpdateOperationState::Available
                            | crate::updater::state::UpdateOperationState::Staged
                    );
                    let label = if let Some(version) = update_status.staged_version {
                        format!("Update: v{} staged", version)
                    } else if let Some(version) = update_status.latest_version {
                        format!("Update: v{} available", version)
                    } else {
                        match update_status.state {
                            crate::updater::state::UpdateOperationState::Checking => {
                                "Update: checking".to_string()
                            }
                            crate::updater::state::UpdateOperationState::Downloading => {
                                "Update: downloading".to_string()
                            }
                            crate::updater::state::UpdateOperationState::Installing => {
                                "Update: installing".to_string()
                            }
                            crate::updater::state::UpdateOperationState::Failed => {
                                "Update: failed".to_string()
                            }
                            _ => "Update: up to date".to_string(),
                        }
                    };
                    stats.update_update_status(label, install_enabled);
                }
            },
        ));
    }

    let local_files_dir = config_dir.join("localFiles");
    tokio::fs::create_dir_all(&local_files_dir).await?;
    if cfg.enable_local_addon_scan {
        background_tasks.push(local_addon::scan_background(
            local_files_dir.to_string_lossy().to_string(),
            state.local_index.clone(),
        ));
    }

    let (shutdown_tx, mut shutdown_rx) = tokio::sync::mpsc::channel(1);
    if cfg.use_tui
        && let Some(rx) = tui_rx
    {
        tui::start_tui(Arc::new(state.clone()), rx, shutdown_tx);
    }

    let security = SecurityConfig::from_server_config(&cfg);
    if let Ok(mut guard) = ACTIVE_SECURITY.write() {
        *guard = Some(security.clone());
    }
    bump_state_generation();
    let app = build_router_with_security(state, security);

    tracing::info!("listening on {}", bound_http_addr);
    if cfg.print_startup {
        println!("listening on {}", bound_http_addr);
        println!("EngineFS server started at {}", base_url);
    }
    if let Some(ready_tx) = ready_tx {
        let _ = ready_tx.send(bound_http_addr);
    }

    let (shutdown_started_tx, mut shutdown_started_rx) =
        tokio::sync::oneshot::channel::<ShutdownSource>();
    let listen_for_ctrl_c = cfg.listen_for_ctrl_c;
    let shutdown = async move {
        let source = tokio::select! {
            _ = maybe_ctrl_c(listen_for_ctrl_c) => {
                tracing::info!("Ctrl+C received, shutting down");
                ShutdownSource::CtrlC
            }
            _ = shutdown_rx.recv() => {
                tracing::info!("Shutdown signal received from TUI, shutting down");
                ShutdownSource::Tui
            }
            _ = external_shutdown_rx.recv() => {
                tracing::info!("Shutdown signal received from external controller, shutting down");
                ShutdownSource::External
            }
        };

        let _ = shutdown_started_tx.send(source);
    };

    let https_cert_path = config_dir.join("https-cert.pem");
    let https_key_path = config_dir.join("https-key.pem");

    if let Some(https_addr) = cfg.https_addr {
        if https_cert_path.exists() && https_key_path.exists() {
            tracing::info!("Found HTTPS certificates, starting HTTPS server on {https_addr}");
            let https_app = app.clone();
            let https_config = axum_server::tls_rustls::RustlsConfig::from_pem_file(
                https_cert_path,
                https_key_path,
            )
            .await?;

            background_tasks.push(diagnostics::logging::spawn_logged(
                "https-server",
                async move {
                    if let Err(e) = axum_server::bind_rustls(https_addr, https_config)
                        .serve(https_app.into_make_service_with_connect_info::<SocketAddr>())
                        .await
                    {
                        tracing::error!("HTTPS server error: {}", e);
                    }
                },
            ));
        } else {
            tracing::info!(
                "No HTTPS certificates found in {:?}, skipping HTTPS server on {:?}",
                config_dir,
                https_addr
            );
        }
    }

    let server = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .into_future();

    tokio::pin!(server);

    let shutdown_source = tokio::select! {
        result = &mut server => {
            result?;
            match shutdown_started_rx.try_recv() {
                Ok(source) => Some(source),
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => None,
                Err(tokio::sync::oneshot::error::TryRecvError::Closed) => None,
            }
        }
        Ok(source) = &mut shutdown_started_rx => {
            match tokio::time::timeout(cfg.graceful_shutdown_timeout, &mut server).await {
                Ok(result) => {
                    result?;
                }
                Err(_) => {
                    if cfg.exit_process_on_shutdown_timeout {
                        tracing::warn!(
                            ?source,
                            timeout_secs = cfg.graceful_shutdown_timeout.as_secs(),
                            "Shutdown taking too long, forcing process exit"
                        );
                        std::process::exit(0);
                    }

                    tracing::warn!(
                        ?source,
                        timeout_secs = cfg.graceful_shutdown_timeout.as_secs(),
                        "Shutdown taking too long, dropping server future so restart can continue"
                    );
                }
            }
            Some(source)
        }
    };

    for task in background_tasks {
        task.abort();
    }

    #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
    {
        if let Ok(mut guard) = GLOBAL_STATE.write() {
            *guard = None;
        }
        bump_state_generation();
    }

    Ok(shutdown_source)
}

async fn maybe_ctrl_c(enabled: bool) {
    if enabled {
        let _ = tokio::signal::ctrl_c().await;
    } else {
        pending::<()>().await;
    }
}

fn connectable_addr(addr: SocketAddr) -> SocketAddr {
    match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port())
        }
        IpAddr::V6(ip) if ip.is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), addr.port())
        }
        _ => addr,
    }
}

pub fn build_router(state: AppState) -> Router {
    let security = ACTIVE_SECURITY
        .read()
        .ok()
        .and_then(|guard| guard.clone())
        .unwrap_or_else(SecurityConfig::from_env);
    build_router_with_security(state, security)
}

#[derive(Clone, Debug)]
pub struct SecurityConfig {
    pub auth_token: Option<String>,
    pub allow_lan: bool,
}

impl SecurityConfig {
    pub fn from_env() -> Self {
        let auth_token = std::env::var("STREMIO_SERVER_AUTH_TOKEN")
            .ok()
            .filter(|t| !t.trim().is_empty());
        let allow_lan = std::env::var("STREMIO_SERVER_ALLOW_LAN")
            .is_ok_and(|v| matches!(v.as_str(), "1" | "true" | "TRUE" | "yes"))
            && auth_token.is_some();
        Self {
            auth_token,
            allow_lan,
        }
    }

    /// Builds the security configuration for a server instance. Embedded
    /// configs are hermetic: they never read process environment variables, so
    /// a stale `STREMIO_SERVER_AUTH_TOKEN` in the desktop session cannot change
    /// the in-process server's auth behavior. Standalone binaries resolve their
    /// token in [`ServerConfig::binary_default`] and
    /// [`load_or_create_standalone_auth_token`].
    pub fn from_server_config(cfg: &ServerConfig) -> Self {
        let auth_token = cfg.auth_token.clone().filter(|t| !t.trim().is_empty());
        let allow_lan = cfg.allow_lan && auth_token.is_some();
        Self {
            auth_token,
            allow_lan,
        }
    }
}

pub fn build_router_with_security(state: AppState, security: SecurityConfig) -> Router {
    fn peer_from_request(req: &axum::extract::Request) -> Option<SocketAddr> {
        req.extensions()
            .get::<axum::extract::ConnectInfo<SocketAddr>>()
            .map(|info| info.0)
    }

    async fn fallback_handler(req: axum::extract::Request) -> impl axum::response::IntoResponse {
        diagnostics::logging::log_unhandled(
            "no matching route (404)",
            StatusCode::NOT_FOUND.as_u16(),
            peer_from_request(&req),
            req.method(),
            req.uri(),
            Some(req.version()),
            req.headers(),
        );
        StatusCode::NOT_FOUND
    }

    async fn method_not_allowed_handler(
        req: axum::extract::Request,
    ) -> impl axum::response::IntoResponse {
        diagnostics::logging::log_unhandled(
            "method not allowed for matched route (405)",
            StatusCode::METHOD_NOT_ALLOWED.as_u16(),
            peer_from_request(&req),
            req.method(),
            req.uri(),
            Some(req.version()),
            req.headers(),
        );
        StatusCode::METHOD_NOT_ALLOWED
    }

    Router::new()
        .route("/", get(root_redirect))
        .route("/heartbeat", get(routes::system::heartbeat))
        .route("/stats.json", get(routes::system::get_stats))
        .route("/network-info", get(routes::system::network_info))
        .nest("/update", routes::update::router())
        .route("/diagnostics/memory", get(diagnostics::memory))
        .route("/diagnostics/streams", get(diagnostics::streams))
        .route("/diagnostics/crashes", get(diagnostics::crashes))
        .route("/diagnostics/logs", get(diagnostics::logs))
        .route("/diagnostics/logs/current", get(diagnostics::current_log))
        .route("/diagnostics/export", get(diagnostics::export))
        .route(
            "/settings",
            get(routes::system::get_settings).post(routes::system::set_settings),
        )
        .route("/list", get(routes::engine::list_engines))
        .route("/removeAll", get(routes::engine::remove_all_engines))
        .route(
            "/create",
            get(routes::engine::create_engine).post(routes::engine::create_engine),
        )
        .route(
            "/{infoHash}/create",
            get(routes::engine::create_magnet_get).post(routes::engine::create_magnet),
        )
        .nest("/{ipc_key}/downloader", routes::downloader::router())
        .route("/{infoHash}/remove", get(routes::engine::remove_engine))
        .route(
            "/{infoHash}/stats.json",
            get(routes::system::get_engine_stats),
        )
        .route(
            "/{infoHash}/{idx}/stats.json",
            get(routes::system::get_file_stats),
        )
        .route("/{infoHash}/peers", get(routes::peers::get_peers))
        .route(
            "/stream/{infoHash}/{fileIdx}",
            get(routes::stream::stream_video).head(routes::stream::head_stream_video),
        )
        .route(
            "/{infoHash}/{fileIdx}",
            get(routes::stream::stream_video).head(routes::stream::head_stream_video),
        )
        .route(
            "/subtitles.vtt",
            get(routes::subtitles::proxy_subtitles_vtt),
        )
        .route(
            "/subtitles.{ext}",
            get(routes::subtitles::proxy_subtitles_ext),
        )
        .route(
            "/{infoHash}/{fileIdx}/subtitles.vtt",
            get(routes::subtitles::get_subtitles_vtt),
        )
        .route(
            "/{infoHash}/{fileIdx}/subtitles.{ext}",
            get(routes::subtitles::get_subtitles_ext),
        )
        .route(
            "/{infoHash}/{fileIdx}/sidecarSubtitles",
            get(routes::subtitles::sidecar_subtitles),
        )
        .route("/cache/summary", get(cache_cleaner::get_cache_summary))
        .route(
            "/cache/purge",
            axum::routing::post(cache_cleaner::purge_cache_file),
        )
        .route("/opensubHash", get(routes::subtitles::opensub_hash))
        .route(
            "/opensubHash/{infoHash}/{fileIdx}",
            get(routes::subtitles::opensub_hash_path),
        )
        .route("/subtitlesTracks", get(routes::subtitles::subtitles_tracks))
        .route("/device-info", get(routes::system::get_device_info))
        .route("/hwaccel-profiler", get(routes::system::hwaccel_profiler))
        .route("/get-https", get(routes::system::get_https))
        .nest("/yt", routes::youtube::router())
        .nest("/rar", routes::archive::router())
        .nest("/zip", routes::archive::router())
        .nest("/7zip", routes::archive::router())
        .nest("/tar", routes::archive::router())
        .nest("/tgz", routes::archive::router())
        .nest("/nzb", routes::nzb::router())
        .nest("/local-addon", local_addon::get_router())
        .route(
            "/proxy",
            axum::routing::any(routes::proxy::proxy_root_handler),
        )
        .route(
            "/proxy/",
            axum::routing::any(routes::proxy::proxy_root_handler),
        )
        .route(
            "/proxy/{*rest}",
            axum::routing::any(routes::proxy::proxy_handler),
        )
        .nest("/ftp", routes::ftp::router())
        .route("/samples/{filename}", get(routes::system::get_samples))
        .route("/hlsv2/status", get(routes::hls::hls_status))
        .route("/hlsv2/{id}/destroy", get(routes::hls::hls_destroy))
        .route("/hlsv2/{id}/burn", get(routes::hls::hls_burn))
        .route(
            "/hlsv2/{hash}/master.m3u8",
            get(routes::hls::master_playlist_by_url),
        )
        .route("/hlsv2/{id}/{resource}", get(routes::hls::hls_v2_resource))
        .route(
            "/hlsv2/{infoHash}/{fileIdx}/master.m3u8",
            get(routes::hls::get_master_playlist),
        )
        .route(
            "/hlsv2/{infoHash}/{fileIdx}/{resource}",
            get(routes::hls::handle_hls_resource),
        )
        .route(
            "/hlsv2/{infoHash}/{fileIdx}/{track}/{segment}",
            get(routes::hls::handle_hls_fmp4_segment),
        )
        .route("/hlsv2/probe", get(routes::hls::probe_by_url))
        .route("/probe", get(routes::hls::probe_by_url))
        .route("/probe/{infoHash}/{fileIdx}", get(routes::hls::get_probe))
        .route("/tracks/{*url}", get(routes::hls::get_tracks_by_url))
        .route(
            "/{first}/{second}/{resource}",
            get(routes::hls::legacy_hls_resource),
        )
        .route(
            "/{first}/{second}/{variant}/{seg}",
            get(routes::hls::legacy_hls_segment),
        )
        .route("/thumb.jpg", get(|| async { StatusCode::NOT_FOUND }))
        .nest("/casting", routes::casting::router())
        .route("/favicon.ico", get(|| async { StatusCode::NOT_FOUND }))
        .fallback(fallback_handler)
        .method_not_allowed_fallback(method_not_allowed_handler)
        .layer(
            TraceLayer::new_for_http().make_span_with(|request: &axum::http::Request<_>| {
                tracing::info_span!(
                    "request",
                    method = %request.method(),
                    path = request.uri().path(),
                )
            }),
        )
        .layer(middleware::from_fn_with_state(
            security,
            local_security_guard,
        ))
        .layer(CatchPanicLayer::new())
        .layer(loopback_cors_layer())
        .with_state(state)
}

fn loopback_cors_layer() -> CorsLayer {
    CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(|origin: &HeaderValue, _| {
            is_allowed_origin(origin)
        }))
        .allow_methods([
            axum::http::Method::GET,
            axum::http::Method::POST,
            axum::http::Method::HEAD,
            axum::http::Method::OPTIONS,
        ])
        .allow_headers([
            header::CONTENT_TYPE,
            header::AUTHORIZATION,
            header::RANGE,
            header::IF_RANGE,
            axum::http::HeaderName::from_static("x-stremio-token"),
        ])
}

fn is_loopback_host(host: &str) -> bool {
    let bare = if let Some(rest) = host.strip_prefix('[') {
        match rest.split_once(']') {
            Some((addr, tail)) => {
                if !tail.is_empty() && !tail.starts_with(':') {
                    return false;
                }
                addr
            }
            None => return false,
        }
    } else {
        match host.rsplit_once(':') {
            Some((addr, port)) if port.bytes().all(|b| b.is_ascii_digit()) => addr,
            Some(_) => return false,
            None => host,
        }
    };
    bare.eq_ignore_ascii_case("localhost")
        || bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn is_allowed_origin(origin: &HeaderValue) -> bool {
    let Ok(raw) = origin.to_str() else {
        return false;
    };
    let Ok(url) = url::Url::parse(raw) else {
        return false;
    };
    if url.scheme() == "stremio" {
        return true;
    }
    matches!(url.scheme(), "http" | "https") && url.host_str().is_some_and(is_loopback_host)
}

/// Browser requests must be same-origin with the server (or come from the
/// `stremio` scheme). Allowing arbitrary loopback ports let any local web page
/// issue credentialed requests to the server (CSRF).
fn is_allowed_origin_for_host(origin: &HeaderValue, host: Option<&str>) -> bool {
    let Ok(raw) = origin.to_str() else {
        return false;
    };
    let Ok(origin_url) = url::Url::parse(raw) else {
        return false;
    };
    if origin_url.scheme() == "stremio" {
        return true;
    }
    if !matches!(origin_url.scheme(), "http" | "https")
        || !origin_url.host_str().is_some_and(is_loopback_host)
    {
        return false;
    }
    let Some(host) = host else {
        return false;
    };
    let candidate = format!("{}://{}", origin_url.scheme(), host);
    let Ok(candidate_url) = url::Url::parse(&candidate) else {
        return false;
    };
    candidate_url.origin() == origin_url.origin()
}

/// Explicit allowlist of unauthenticated read-only routes reachable from
/// loopback without a token. Everything else is denied by default whenever a
/// token is configured, so newly added routes cannot accidentally ship open.
fn is_public_route(method: &axum::http::Method, path: &str) -> bool {
    if !matches!(*method, axum::http::Method::GET | axum::http::Method::HEAD) {
        return false;
    }
    if matches!(path, "/" | "/heartbeat" | "/favicon.ico" | "/thumb.jpg") {
        return true;
    }
    let trimmed = path.trim_start_matches('/');
    let segments: Vec<&str> = trimmed.split('/').collect();
    let is_subtitle_file = |name: &str| {
        matches!(
            name,
            "subtitles.vtt" | "subtitles.srt" | "subtitles.ass" | "subtitles.ssa"
        )
    };
    match segments.as_slice() {
        [only] => is_subtitle_file(only),
        [hash, file_idx] => {
            net_security::is_valid_info_hash(hash) && file_idx.parse::<u32>().is_ok()
        }
        ["stream", hash, file_idx] => {
            net_security::is_valid_info_hash(hash) && file_idx.parse::<u32>().is_ok()
        }
        [hash, file_idx, subtitle]
            if net_security::is_valid_info_hash(hash) && file_idx.parse::<u32>().is_ok() =>
        {
            is_subtitle_file(subtitle)
        }
        _ => false,
    }
}

fn is_sensitive_control_path(path: &str) -> bool {
    path == "/settings"
        || path == "/removeAll"
        || path == "/create"
        || path == "/get-https"
        || path == "/update"
        || path.starts_with("/update/")
        || path == "/hlsv2"
        || path.starts_with("/hlsv2/")
        || path == "/probe"
        || path.starts_with("/probe/")
        || path.starts_with("/tracks/")
        || path == "/yt"
        || path.starts_with("/yt/")
        || path.starts_with("/diagnostics")
        || path.starts_with("/cache")
        || path.starts_with("/proxy")
        || path.starts_with("/ftp")
        || path.starts_with("/casting")
        || path.starts_with("/zip")
        || path.starts_with("/rar")
        || path.starts_with("/7zip")
        || path.starts_with("/tar")
        || path.starts_with("/tgz")
        || path.starts_with("/nzb")
        || path == "/list"
        || path == "/stats.json"
        || path == "/network-info"
        || path == "/device-info"
        || path == "/hwaccel-profiler"
        || path.starts_with("/opensubHash")
        || path.starts_with("/subtitlesTracks")
        || path.starts_with("/local-addon")
        || path.starts_with("/samples")
        || path.ends_with("/downloader")
        || path.contains("/downloader/")
        || path.ends_with("/create")
        || path.ends_with("/remove")
}

fn is_cross_site_fetch(req: &Request) -> bool {
    req.headers()
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.eq_ignore_ascii_case("cross-site") || v.eq_ignore_ascii_case("same-site")
        })
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

fn request_matches_token(req: &Request, expected: &str) -> bool {
    if let Some(token) = req
        .headers()
        .get("x-stremio-token")
        .and_then(|v| v.to_str().ok())
    {
        return constant_time_eq(token.as_bytes(), expected.as_bytes());
    }
    if let Some(auth) = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        && let Some(token) = auth.strip_prefix("Bearer ")
    {
        return constant_time_eq(token.as_bytes(), expected.as_bytes());
    }
    false
}

fn peer_is_loopback(req: &Request) -> Option<bool> {
    req.extensions()
        .get::<axum::extract::ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip().is_loopback())
}

async fn local_security_guard(
    State(security): State<SecurityConfig>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    let is_local_peer = peer_is_loopback(&req);

    // 1. Enforce peer source IP check when ConnectInfo is available so spoofed
    //    `Host: 127.0.0.1` headers from LAN peers can never bypass the guard.
    if let Some(false) = is_local_peer
        && !security.allow_lan
    {
        return (StatusCode::FORBIDDEN, "Remote access disabled").into_response();
    }

    // 2. Enforce Host allowlist (defense against DNS rebinding). In loopback
    //    mode, reject unknown or malformed hosts.
    if !security.allow_lan {
        if let Some(host) = req.headers().get(header::HOST) {
            if !host.to_str().ok().is_some_and(is_loopback_host) {
                return (StatusCode::FORBIDDEN, "Forbidden host").into_response();
            }
        } else if is_local_peer.is_some() {
            return (StatusCode::FORBIDDEN, "Missing host header").into_response();
        }
    }

    // 3. Reject cross-origin browser requests and cross-site/same-site Fetch
    //    metadata (blocks CSRF against GET endpoints from other local ports).
    let host_header = req
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok());
    if let Some(origin) = req.headers().get(header::ORIGIN)
        && !is_allowed_origin_for_host(origin, host_header)
    {
        return (StatusCode::FORBIDDEN, "Forbidden origin").into_response();
    }
    if is_cross_site_fetch(&req) {
        return (StatusCode::FORBIDDEN, "Cross-site request blocked").into_response();
    }
    // Top-level browser navigations to state-changing control endpoints are
    // never legitimate and can be triggered without CORS (e.g. <img>/link).
    if is_sensitive_control_path(path)
        && req
            .headers()
            .get("sec-fetch-mode")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|mode| mode.eq_ignore_ascii_case("navigate"))
    {
        return (
            StatusCode::FORBIDDEN,
            "Navigation to control endpoint blocked",
        )
            .into_response();
    }

    // 4. Token enforcement (default-deny allowlist):
    //    - In LAN mode, every endpoint except `/heartbeat` requires the token.
    //    - On loopback, only explicit read-only playback/subtitle routes are
    //      public; every other endpoint requires the token when configured.
    let requires_token = if security.allow_lan && is_local_peer != Some(true) {
        path != "/heartbeat"
    } else {
        !is_public_route(req.method(), path)
    };
    if requires_token
        && let Some(expected) = security.auth_token.as_deref()
        && !request_matches_token(&req, expected)
    {
        return (StatusCode::UNAUTHORIZED, "Missing or invalid server token").into_response();
    }

    next.run(req).await
}

async fn root_redirect(State(state): State<AppState>) -> Redirect {
    let encoded_url = urlencoding::encode(&state.base_url);
    Redirect::temporary(&format!(
        "https://web.stremio.com/#/?streamingServer={}",
        encoded_url
    ))
}

#[cfg(test)]
mod security_tests {
    use super::*;
    use axum::{body::Body, extract::ConnectInfo, http::Request};
    use tower::ServiceExt;

    fn test_app(security: SecurityConfig) -> Router {
        Router::new()
            .route("/heartbeat", get(|| async { "ok" }))
            .route("/settings", get(|| async { "secret" }))
            .route("/ftp/test.mp4", get(|| async { "ftp" }))
            .route("/proxy/", get(|| async { "proxy" }))
            .route("/subtitles.vtt", get(|| async { "WEBVTT" }))
            .route(
                "/{infoHash}/{fileIdx}/subtitles.vtt",
                get(|| async { "WEBVTT" }),
            )
            .layer(middleware::from_fn_with_state(
                security,
                local_security_guard,
            ))
    }

    #[test]
    fn loopback_host_blocks_dns_rebinding() {
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("127.0.0.1:11470"));
        assert!(is_loopback_host("localhost:11470"));
        assert!(is_loopback_host("[::1]:11470"));
        assert!(!is_loopback_host("evil.com"));
        assert!(!is_loopback_host("127.0.0.1.evil.com"));
        assert!(!is_loopback_host("localhost.evil.com:11470"));
    }

    #[test]
    fn origin_allowlist_blocks_external_websites() {
        assert!(is_allowed_origin(&HeaderValue::from_static(
            "http://127.0.0.1:11470"
        )));
        assert!(is_allowed_origin(&HeaderValue::from_static(
            "http://localhost:8080"
        )));
        assert!(!is_allowed_origin(&HeaderValue::from_static(
            "https://evil.example"
        )));
        assert!(!is_allowed_origin(&HeaderValue::from_static("null")));
        assert!(!is_allowed_origin(&HeaderValue::from_static(
            "https://127.0.0.1.evil.example"
        )));
    }

    #[test]
    fn sensitive_paths_are_classified() {
        assert!(is_sensitive_control_path("/settings"));
        assert!(is_sensitive_control_path("/removeAll"));
        assert!(is_sensitive_control_path("/create"));
        assert!(is_sensitive_control_path("/abc123/create"));
        assert!(is_sensitive_control_path("/abc123/remove"));
        assert!(is_sensitive_control_path("/proxy/?d=https://example.com"));
        assert!(is_sensitive_control_path("/ftp/movie.mp4"));
        assert!(is_sensitive_control_path("/casting/transcode"));
        assert!(is_sensitive_control_path("/zip/create"));
        assert!(is_sensitive_control_path("/nzb/create"));
        assert!(is_sensitive_control_path("/diagnostics/logs"));
        assert!(!is_sensitive_control_path("/abc123/0"));
        assert!(!is_sensitive_control_path("/subtitles.vtt"));
        assert!(!is_sensitive_control_path("/subtitles.srt"));
        assert!(!is_sensitive_control_path("/abc123/0/subtitles.vtt"));
        assert!(!is_sensitive_control_path("/abc123/subtitles.ass"));
        assert!(is_sensitive_control_path("/subtitlesTracks"));
        assert!(is_sensitive_control_path("/opensubHash"));
        assert!(is_sensitive_control_path("/device-info"));
        assert!(is_sensitive_control_path("/local-addon/catalog/x.json"));
        assert!(is_sensitive_control_path("/casting/transcode"));
        assert!(is_sensitive_control_path("/abc/downloader/create"));
        assert!(is_sensitive_control_path("/stats.json"));
        assert!(!is_sensitive_control_path("/heartbeat"));
    }

    #[test]
    fn same_origin_origin_check_blocks_cross_port_loopback() {
        let same = HeaderValue::from_static("http://127.0.0.1:11470");
        assert!(is_allowed_origin_for_host(&same, Some("127.0.0.1:11470")));
        assert!(!is_allowed_origin_for_host(&same, Some("127.0.0.1:8080")));
        let other_port = HeaderValue::from_static("http://localhost:8080");
        assert!(!is_allowed_origin_for_host(
            &other_port,
            Some("127.0.0.1:11470")
        ));
        assert!(!is_allowed_origin_for_host(&same, None));
        let stremio = HeaderValue::from_static("stremio://app");
        assert!(is_allowed_origin_for_host(&stremio, None));
    }

    #[tokio::test]
    async fn rejects_remote_peer_even_with_spoofed_loopback_host() {
        let app = test_app(SecurityConfig {
            auth_token: None,
            allow_lan: false,
        });
        let mut req = Request::builder()
            .uri("/settings")
            .header(header::HOST, "127.0.0.1:11470")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([192, 168, 1, 50], 54321))));
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn rejects_cross_site_fetch_and_enforces_token() {
        let app = test_app(SecurityConfig {
            auth_token: Some("secret-token".to_string()),
            allow_lan: false,
        });
        let cross_site = Request::builder()
            .uri("/heartbeat")
            .header(header::HOST, "127.0.0.1:11470")
            .header("sec-fetch-site", "cross-site")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(cross_site).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );

        let no_token = Request::builder()
            .uri("/ftp/test.mp4")
            .header(header::HOST, "127.0.0.1:11470")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(no_token).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );

        let with_token = Request::builder()
            .uri("/ftp/test.mp4")
            .header(header::HOST, "127.0.0.1:11470")
            .header("x-stremio-token", "secret-token")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(with_token).await.unwrap().status(),
            StatusCode::OK
        );

        let proxy_no_token = Request::builder()
            .uri("/proxy/?d=https://example.com/master.m3u8")
            .header(header::HOST, "127.0.0.1:11470")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(proxy_no_token).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );

        let proxy_with_token = Request::builder()
            .uri("/proxy/?d=https://example.com/master.m3u8")
            .header(header::HOST, "127.0.0.1:11470")
            .header("x-stremio-token", "secret-token")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone()
                .oneshot(proxy_with_token)
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        let sub_no_token = Request::builder()
            .uri("/subtitles.vtt?from=https://example.com/ar.vtt")
            .header(header::HOST, "127.0.0.1:11470")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(sub_no_token).await.unwrap().status(),
            StatusCode::OK
        );

        let embedded_sub_no_token = Request::builder()
            .uri("/0000000000000000000000000000000000000000/0/subtitles.vtt")
            .header(header::HOST, "127.0.0.1:11470")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone()
                .oneshot(embedded_sub_no_token)
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        // Any route outside the explicit read-only allowlist is denied by
        // default without a token, including routes added in the future.
        for protected in [
            "/list",
            "/diagnostics/memory",
            "/local-addon/manifest.json",
            "/0000000000000000000000000000000000000000/create",
            "/update/status",
            "/00/subtitles.vtt",
        ] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(protected)
                        .header(header::HOST, "127.0.0.1:11470")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::UNAUTHORIZED,
                "route {protected} must require the token"
            );
        }
    }

    #[test]
    fn public_route_allowlist_is_read_only_and_strict() {
        let get = axum::http::Method::GET;
        let post = axum::http::Method::POST;
        let hash = "0000000000000000000000000000000000000000";
        assert!(is_public_route(&get, "/heartbeat"));
        assert!(is_public_route(&get, "/subtitles.vtt"));
        assert!(is_public_route(&get, "/subtitles.srt"));
        assert!(is_public_route(&get, &format!("/{hash}/0")));
        assert!(is_public_route(&get, &format!("/stream/{hash}/12")));
        assert!(is_public_route(&get, &format!("/{hash}/0/subtitles.vtt")));
        assert!(!is_public_route(&post, "/heartbeat"));
        assert!(!is_public_route(&get, "/subtitles.json"));
        assert!(!is_public_route(&get, &format!("/{hash}/0/subtitles.exe")));
        assert!(!is_public_route(&get, "/settings"));
        assert!(!is_public_route(&get, "/list"));
        assert!(!is_public_route(&get, "/proxy/?d=https://example.com"));
        assert!(!is_public_route(&get, &format!("/{hash}/create")));
        assert!(!is_public_route(&get, "/update/status"));
        assert!(!is_public_route(&get, "/local-addon/manifest.json"));
        assert!(!is_public_route(&get, "/diagnostics/logs"));
        assert!(!is_public_route(&get, &format!("/{hash}/0/peers")));
    }

    #[test]
    fn standalone_auth_token_is_persisted_with_stable_value() {
        let dir = tempfile::tempdir().expect("tempdir");
        let first = load_or_create_standalone_auth_token(dir.path()).expect("create token");
        assert!(first.len() >= AUTH_TOKEN_MIN_BYTES);
        let second = load_or_create_standalone_auth_token(dir.path()).expect("reload token");
        assert_eq!(first, second);
        let stored = std::fs::read_to_string(dir.path().join(STANDALONE_AUTH_TOKEN_FILE))
            .expect("token file");
        assert_eq!(stored.trim(), first);

        // A malformed/too-short legacy token file is replaced safely.
        std::fs::write(dir.path().join(STANDALONE_AUTH_TOKEN_FILE), "short")
            .expect("write invalid token");
        let regenerated =
            load_or_create_standalone_auth_token(dir.path()).expect("regenerate token");
        assert!(regenerated.len() >= AUTH_TOKEN_MIN_BYTES);
        assert_ne!(regenerated, "short");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(dir.path().join(STANDALONE_AUTH_TOKEN_FILE))
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}
