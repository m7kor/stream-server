use crate::routes::system::ServerSettings;
use enginefs::EngineFS;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

use crate::local_addon::LocalIndex;

pub const ARCHIVE_SESSION_TTL: Duration = Duration::from_secs(2 * 60 * 60);
pub const NZB_SESSION_TTL: Duration = Duration::from_secs(2 * 60 * 60);
pub const MAX_ARCHIVE_SESSIONS: usize = 64;
pub const MAX_NZB_SESSIONS: usize = 64;
pub const SESSION_CLEANUP_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub struct AppState {
    pub engine: Arc<EngineFS>,
    pub download_engine: Arc<EngineFS>,
    pub download_engine_disk_backed: bool,
    pub settings: Arc<RwLock<ServerSettings>>,
    pub settings_path: PathBuf,
    pub config_dir: PathBuf,
    pub log_dir: PathBuf,
    pub base_url: String,
    pub http_addr: SocketAddr,
    pub update_install_exit_enabled: bool,
    pub updater: Arc<crate::updater::UpdateManager>,
    pub local_index: LocalIndex,
    pub archive_cache: Arc<dashmap::DashMap<String, crate::archives::ArchiveSession>>,
    pub nzb_sessions: Arc<dashmap::DashMap<String, crate::archives::nzb::session::NzbSession>>,
    pub devices: Arc<RwLock<Vec<crate::ssdp::Device>>>,
}

impl AppState {
    /// EngineFS that owns stream/HLS torrents: the disk-backed download engine when
    /// available, otherwise the memory-only engine. Mirrors the selection in
    /// `routes::stream` so HLS playback and the `/stream` loopback share one torrent
    /// instead of spinning up a redundant memory-only copy that never evicts pieces.
    pub fn stream_engine(&self) -> Arc<EngineFS> {
        if self.download_engine_disk_backed {
            self.download_engine.clone()
        } else {
            self.engine.clone()
        }
    }

    /// Removes expired archive/NZB sessions immediately. Callers should invoke
    /// this periodically (the server runs a background reaper) so idle checks
    /// are not pinned forever by abandoned sessions.
    pub fn prune_expired_sessions(&self) -> usize {
        let archives = retain_fresh_sessions(
            &self.archive_cache,
            |session| session.created,
            ARCHIVE_SESSION_TTL,
        );
        let nzbs = retain_fresh_sessions(
            &self.nzb_sessions,
            |session| session.created,
            NZB_SESSION_TTL,
        );
        archives + nzbs
    }

    #[allow(unused)]
    pub fn new(engine: Arc<EngineFS>, settings: ServerSettings, config_dir: PathBuf) -> Self {
        let log_dir = config_dir.join("logs");
        Self::new_with_shared_settings_and_log_dir(
            engine,
            Arc::new(RwLock::new(settings)),
            config_dir,
            log_dir,
        )
    }

    #[allow(unused)]
    pub fn new_with_shared_settings(
        engine: Arc<EngineFS>,
        settings: Arc<RwLock<ServerSettings>>,
        config_dir: PathBuf,
    ) -> Self {
        let log_dir = config_dir.join("logs");
        Self::new_with_shared_settings_and_log_dir(engine, settings, config_dir, log_dir)
    }

    pub fn new_with_shared_settings_and_log_dir(
        engine: Arc<EngineFS>,
        settings: Arc<RwLock<ServerSettings>>,
        config_dir: PathBuf,
        log_dir: PathBuf,
    ) -> Self {
        Self::new_with_shared_settings_log_dir_and_download_engine(
            engine.clone(),
            engine,
            false,
            settings,
            config_dir,
            log_dir,
        )
    }

    pub fn new_with_shared_settings_log_dir_and_download_engine(
        engine: Arc<EngineFS>,
        download_engine: Arc<EngineFS>,
        download_engine_disk_backed: bool,
        settings: Arc<RwLock<ServerSettings>>,
        config_dir: PathBuf,
        log_dir: PathBuf,
    ) -> Self {
        let settings_path = config_dir.join("settings.json");
        let updater = Arc::new(crate::updater::UpdateManager::new(config_dir.clone()));

        Self {
            engine,
            download_engine,
            download_engine_disk_backed,
            settings,
            settings_path,
            config_dir,
            log_dir,
            base_url: "http://127.0.0.1:11470".to_string(),
            http_addr: SocketAddr::from(([127, 0, 0, 1], 11470)),
            update_install_exit_enabled: true,
            updater,
            local_index: LocalIndex::new(),
            archive_cache: Arc::new(dashmap::DashMap::new()),
            nzb_sessions: Arc::new(dashmap::DashMap::new()),
            devices: Arc::new(RwLock::new(Vec::new())),
        }
    }

    pub async fn save_settings(&self) -> anyhow::Result<()> {
        let settings = self.settings.read().await.clone();
        let json = serialize_settings_for_disk(&self.settings_path, &settings)?;

        // Ensure parent directory exists
        if let Some(parent) = self.settings_path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }

        write_settings_file(&self.settings_path, json).await?;
        tracing::info!("Settings saved to {:?}", self.settings_path);
        Ok(())
    }

    pub fn load_settings(
        config_dir: &std::path::Path,
        defaults: &ServerSettings,
    ) -> ServerSettings {
        let settings_path = config_dir.join("settings.json");

        if settings_path.exists()
            && let Ok(content) = std::fs::read_to_string(&settings_path)
            && let Ok(mut settings) = serde_json::from_str::<ServerSettings>(&content)
        {
            tracing::info!("Loaded settings from {:?}", settings_path);
            // Ensure the cache_root in the loaded settings matches what we expect from runtime?
            // Or do we respect the file?
            // User might have customized it in the file.
            // If it's the default value (empty or old default), maybe update it?
            // For now, let's respect the file, but if missing/empty, use our runtime defaults.
            if settings.cache_root.is_empty() {
                settings.cache_root = defaults.cache_root.clone();
            }
            if settings.bt_max_connections == 0
                || settings.bt_max_connections
                    == enginefs::backend::LEGACY_DEFAULT_BT_MAX_CONNECTIONS
                || settings.bt_max_connections
                    >= enginefs::backend::LEGACY_UNLIMITED_BT_MAX_CONNECTIONS
            {
                tracing::info!(
                    previous_bt_max_connections = settings.bt_max_connections,
                    normalized_bt_max_connections = enginefs::backend::DEFAULT_BT_MAX_CONNECTIONS,
                    "Normalizing legacy torrent connection setting for multi-client stability"
                );
                settings.bt_max_connections = enginefs::backend::DEFAULT_BT_MAX_CONNECTIONS;
            }
            migrate_proxy_password_from_disk(&settings_path, &mut settings);
            return settings;
        }

        tracing::info!("Using default settings");
        defaults.clone()
    }
}

fn retain_fresh_sessions<K, V>(
    map: &dashmap::DashMap<K, V>,
    created_at: impl Fn(&V) -> Instant,
    ttl: Duration,
) -> usize
where
    K: Eq + std::hash::Hash,
{
    let mut removed = 0usize;
    map.retain(|_, session| {
        let fresh = created_at(session).elapsed() < ttl;
        if !fresh {
            removed += 1;
        }
        fresh
    });
    removed
}

/// Wrapper for TrackerStorage that bridges sync trait with async AppState
/// This is created before EngineFS and passed to it for tracker persistence
pub struct TrackerStorageBridge {
    settings: Arc<RwLock<ServerSettings>>,
    settings_path: PathBuf,
}

impl TrackerStorageBridge {
    pub fn new(settings: Arc<RwLock<ServerSettings>>, settings_path: PathBuf) -> Self {
        Self {
            settings,
            settings_path,
        }
    }
}

impl enginefs::TrackerStorage for TrackerStorageBridge {
    fn get_cached_trackers(&self) -> Vec<String> {
        // Use blocking_read for sync access from async context
        // This is safe because we're only reading small data
        let handle = tokio::runtime::Handle::try_current();
        match handle {
            Ok(h) => {
                // We're in an async context, use block_in_place
                tokio::task::block_in_place(|| {
                    h.block_on(async {
                        let settings = self.settings.read().await;
                        settings.cached_trackers.clone()
                    })
                })
            }
            Err(_) => {
                // Not in async context, shouldn't happen but return empty
                Vec::new()
            }
        }
    }

    fn get_last_updated(&self) -> i64 {
        let handle = tokio::runtime::Handle::try_current();
        match handle {
            Ok(h) => tokio::task::block_in_place(|| {
                h.block_on(async {
                    let settings = self.settings.read().await;
                    settings.trackers_last_updated
                })
            }),
            Err(_) => 0,
        }
    }

    fn get_source_url(&self) -> String {
        let handle = tokio::runtime::Handle::try_current();
        match handle {
            Ok(h) => tokio::task::block_in_place(|| {
                h.block_on(async {
                    let settings = self.settings.read().await;
                    settings.trackers_source_url.clone()
                })
            }),
            Err(_) => crate::routes::system::default_trackers_url(),
        }
    }

    fn save_trackers(&self, trackers: Vec<String>, timestamp: i64) {
        let settings = self.settings.clone();
        let settings_path = self.settings_path.clone();

        // Spawn async task to update and save
        tokio::spawn(async move {
            let mut guard = settings.write().await;
            guard.cached_trackers = trackers;
            guard.trackers_last_updated = timestamp;
            let snapshot = guard.clone();
            drop(guard);
            let json = match serialize_settings_for_disk(&settings_path, &snapshot) {
                Ok(j) => j,
                Err(e) => {
                    tracing::error!("Failed to serialize settings: {}", e);
                    return;
                }
            };

            // Ensure parent directory exists
            if let Some(parent) = settings_path.parent()
                && let Err(e) = tokio::fs::create_dir_all(parent).await
            {
                tracing::error!("Failed to create settings directory: {}", e);
                return;
            }

            if let Err(e) = write_settings_file(&settings_path, json).await {
                tracing::error!("Failed to save settings after tracker update: {}", e);
            } else {
                tracing::debug!("Saved cached trackers to settings");
            }
        });
    }
}

/// Writes settings with owner-only permissions and an atomic replace so proxy
/// credentials are not world-readable or left half-written after a crash.
async fn write_settings_file(path: &std::path::Path, json: String) -> std::io::Result<()> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        use std::io::Write;
        let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
        let tmp = parent.join(format!(
            ".{}.{}.tmp",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("settings"),
            uuid::Uuid::new_v4()
        ));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        if let Err(error) = file
            .write_all(json.as_bytes())
            .and_then(|()| file.sync_all())
        {
            let _ = std::fs::remove_file(&tmp);
            return Err(error);
        }
        drop(file);
        if let Err(error) = std::fs::rename(&tmp, &path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(error);
        }
        Ok(())
    })
    .await
    .map_err(std::io::Error::other)?
}

fn proxy_password_account(settings_path: &std::path::Path) -> String {
    use sha2::{Digest, Sha256};
    let canonical =
        std::fs::canonicalize(settings_path).unwrap_or_else(|_| settings_path.to_path_buf());
    let digest = Sha256::digest(canonical.to_string_lossy().as_bytes());
    format!("bt-proxy-password-{}", &hex::encode(digest)[..16])
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
fn keyring_store_proxy_password(
    settings_path: &std::path::Path,
    password: &str,
) -> Result<(), String> {
    let account = proxy_password_account(settings_path);
    let entry =
        keyring::Entry::new("stremio-stream-server", &account).map_err(|err| err.to_string())?;
    if password.is_empty() {
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(err.to_string()),
        }
    } else {
        entry.set_password(password).map_err(|err| err.to_string())
    }
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn keyring_store_proxy_password(
    _settings_path: &std::path::Path,
    _password: &str,
) -> Result<(), String> {
    Err("OS keyring is not enabled on this platform".to_string())
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
fn keyring_load_proxy_password(settings_path: &std::path::Path) -> Option<String> {
    let account = proxy_password_account(settings_path);
    let entry = keyring::Entry::new("stremio-stream-server", &account).ok()?;
    entry.get_password().ok().filter(|value| !value.is_empty())
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn keyring_load_proxy_password(_settings_path: &std::path::Path) -> Option<String> {
    None
}

fn serialize_settings_with_backend<F>(
    settings: &ServerSettings,
    store_password: F,
) -> anyhow::Result<String>
where
    F: FnOnce(&str) -> Result<(), String>,
{
    let mut on_disk = settings.clone();
    match store_password(&settings.bt_proxy_password) {
        Ok(()) => {
            on_disk.bt_proxy_password.clear();
        }
        Err(err) => {
            if !settings.bt_proxy_password.is_empty() {
                tracing::warn!(
                    error = %err,
                    "OS keyring unavailable; keeping btProxyPassword in owner-only settings.json"
                );
            }
        }
    }
    Ok(serde_json::to_string_pretty(&on_disk)?)
}

fn serialize_settings_for_disk(
    settings_path: &std::path::Path,
    settings: &ServerSettings,
) -> anyhow::Result<String> {
    serialize_settings_with_backend(settings, |password| {
        keyring_store_proxy_password(settings_path, password)
    })
}

fn migrate_proxy_password_from_disk(
    settings_path: &std::path::Path,
    settings: &mut ServerSettings,
) {
    if !settings.bt_proxy_password.is_empty() {
        match keyring_store_proxy_password(settings_path, &settings.bt_proxy_password) {
            Ok(()) => {
                let mut scrubbed = settings.clone();
                scrubbed.bt_proxy_password.clear();
                if let Ok(json) = serde_json::to_string_pretty(&scrubbed)
                    && let Err(err) = write_settings_file_sync(settings_path, json)
                {
                    tracing::warn!(
                        error = %err,
                        "migrated btProxyPassword to keyring but failed to scrub settings.json"
                    );
                } else {
                    tracing::info!("migrated btProxyPassword from settings.json to OS keyring");
                }
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "could not migrate btProxyPassword to OS keyring; retaining settings.json copy"
                );
            }
        }
    } else if let Some(password) = keyring_load_proxy_password(settings_path) {
        settings.bt_proxy_password = password;
    }
}

fn write_settings_file_sync(path: &std::path::Path, json: String) -> std::io::Result<()> {
    use std::io::Write;
    let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    let tmp = parent.join(format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("settings"),
        uuid::Uuid::new_v4()
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    if let Err(error) = file
        .write_all(json.as_bytes())
        .and_then(|()| file.sync_all())
    {
        let _ = std::fs::remove_file(&tmp);
        return Err(error);
    }
    drop(file);
    if let Err(error) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(error);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serialize_settings_redacts_proxy_password_when_keyring_succeeds() {
        let settings = ServerSettings {
            bt_proxy_password: "super-secret-password".to_string(),
            ..Default::default()
        };

        let json = serialize_settings_with_backend(&settings, |pw| {
            assert_eq!(pw, "super-secret-password");
            Ok(())
        })
        .expect("serialize settings");
        assert!(!json.contains("super-secret-password"));
    }

    #[test]
    fn serialize_settings_retains_proxy_password_when_keyring_unavailable() {
        let settings = ServerSettings {
            bt_proxy_password: "fallback-password".to_string(),
            ..Default::default()
        };

        let json = serialize_settings_with_backend(&settings, |_| Err("locked".to_string()))
            .expect("serialize settings");
        assert!(json.contains("fallback-password"));
    }

    #[test]
    fn retain_fresh_sessions_prunes_only_expired_entries() {
        struct Entry {
            created: Instant,
        }
        let map = dashmap::DashMap::new();
        let now = Instant::now();
        map.insert("fresh", Entry { created: now });
        map.insert(
            "expired",
            Entry {
                created: now - Duration::from_secs(10),
            },
        );
        assert_eq!(
            retain_fresh_sessions(&map, |entry| entry.created, Duration::from_secs(5)),
            1
        );
        assert!(map.contains_key("fresh"));
        assert!(!map.contains_key("expired"));
        assert_eq!(map.len(), 1);
    }
}
