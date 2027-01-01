use crate::state::AppState;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};

use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use std::path::Path;
use tokio::sync::mpsc;

pub fn start(state: Arc<AppState>) -> JoinHandle<()> {
    tokio::spawn(async move {
        debug!("Cache cleaner started");

        // Unbounded/coalescing channel: the notify callback runs on a dedicated
        // watcher thread and must never block on filesystem events while a
        // cleanup pass is traversing or deleting files.
        let (tx, mut rx) = mpsc::unbounded_channel::<()>();

        // Setup Watcher
        // We use a sync watcher bridge to async channel
        let tx_clone = tx.clone();
        let mut watcher = match RecommendedWatcher::new(
            move |res: Result<Event, notify::Error>| {
                match res {
                    Ok(event) => {
                        // Filter interesting events
                        if matches!(
                            event.kind,
                            notify::EventKind::Create(_)
                                | notify::EventKind::Modify(_)
                                | notify::EventKind::Remove(_)
                        ) {
                            let _ = tx_clone.send(());
                        }
                    }
                    Err(e) => error!("Watch error: {:?}", e),
                }
            },
            notify::Config::default(),
        ) {
            Ok(w) => w,
            Err(e) => {
                error!("Failed to create watcher: {}", e);
                return;
            }
        };

        // Initial watch
        // We might need to retry if directory doesn't exist yet
        let mut download_dirs = vec![
            state.engine.download_dir.clone(),
            state.download_engine.download_dir.clone(),
        ];
        download_dirs.sort();
        download_dirs.dedup();
        for download_dir in &download_dirs {
            if let Err(e) = watcher.watch(download_dir, RecursiveMode::Recursive) {
                warn!("Failed to watch download dir {:?}: {}", download_dir, e);
                // We will try to re-watch inside the loop if needed (omitted for brevity, relying on fallback poll)
            }
        }

        // Timer for fallback polling (1 hour)
        let mut poll_interval = tokio::time::interval(Duration::from_secs(3600));

        // State for debouncing
        let debounce_duration = Duration::from_secs(60); // Wait 60s after last activity to clean
        let mut active_cleaning_timer = Box::pin(tokio::time::sleep(Duration::MAX)); // Inactive initially

        loop {
            tokio::select! {
                // 1. Fallback / Periodic Poll
                _ = poll_interval.tick() => {
                    debug!("Periodic cache clean trigger");
                    if let Err(e) = clean_cache(&state).await {
                        error!("Cache cleaner error: {}", e);
                    }
                    // Re-ensure watch if needed
                    for download_dir in [&state.engine.download_dir, &state.download_engine.download_dir] {
                        if let Err(e) = watcher.watch(download_dir, RecursiveMode::Recursive) {
                            debug!("Retry watch {:?}: {}", download_dir, e);
                        }
                    }
                }

                // 2. File System Event
                Some(_) = rx.recv() => {
                    // Reset debounce timer
                    active_cleaning_timer = Box::pin(tokio::time::sleep(debounce_duration));
                }

                // 3. Debounce Timer Fired
                _ = &mut active_cleaning_timer => {
                    debug!("Debounced cache clean trigger");
                    if let Err(e) = clean_cache(&state).await {
                        error!("Cache cleaner error: {}", e);
                    }
                    // Reset timer to infinite
                    active_cleaning_timer = Box::pin(tokio::time::sleep(Duration::MAX));
                }
            }
        }
    })
}

async fn clean_cache(state: &Arc<AppState>) -> anyhow::Result<()> {
    let settings = state.settings.read().await;
    let limit = settings.cache_size as u64;
    drop(settings); // Release lock

    let mut download_dirs = vec![
        state.engine.download_dir.clone(),
        state.download_engine.download_dir.clone(),
    ];
    download_dirs.sort();
    download_dirs.dedup();
    if download_dirs
        .iter()
        .all(|download_dir| !download_dir.exists())
    {
        return Ok(());
    }

    // 1. Identify protected files matching current active engines
    let protected_paths = active_protected_paths(state).await;

    // 2. Scan and Evict immediately based on age (30 days)
    let thirty_days = Duration::from_secs(30 * 24 * 60 * 60);
    let now = std::time::SystemTime::now();

    let mut files = Vec::new();
    let mut total_size = 0u64;

    for download_dir in &download_dirs {
        if !download_dir.exists() {
            continue;
        }

        let mut entries = walkdir::WalkDir::new(download_dir).into_iter();

        loop {
            match entries.next() {
                Some(Ok(entry)) => {
                    if entry.file_type().is_file() {
                        let path = entry.path().to_path_buf();
                        if path
                            .components()
                            .any(|component| component.as_os_str() == ".metadata")
                        {
                            continue;
                        }
                        // Is protected?
                        let is_protected = protected_paths.contains(&path)
                            || protected_paths.iter().any(|p| path.starts_with(p));

                        if let Ok(metadata) = entry.metadata() {
                            let size = metadata.len();

                            if is_protected {
                                total_size += size;
                                continue;
                            }

                            if let Ok(modified) = metadata.modified() {
                                // Check AGE
                                let age = now
                                    .duration_since(modified)
                                    .unwrap_or(Duration::from_secs(0));
                                if age > thirty_days {
                                    // Re-check live active downloads immediately before
                                    // deleting: the initial snapshot predates this walk.
                                    if is_protected_now(state, &path).await {
                                        total_size += size;
                                        continue;
                                    }
                                    info!("File older than 30 days, deleting: {:?}", path);
                                    if let Err(e) = tokio::fs::remove_file(&path).await {
                                        error!("Failed to delete file {:?}: {}", path, e);
                                        // Count it in total size since we failed to delete?
                                        // Or ignore? Let's count it to be safe for cache limit.
                                        total_size += size;
                                    } else {
                                        // Successfully deleted, do not add to total_size
                                        // Try to clean empty parent dir
                                        if let Some(parent) = path.parent() {
                                            remove_empty_parents(parent, download_dir).await;
                                        }
                                    }
                                } else {
                                    // Keep for potentially size-based eviction
                                    total_size += size;
                                    files.push((path, size, modified));
                                }
                            } else {
                                // Could not read time, keep it but count size
                                total_size += size;
                                files.push((path, size, std::time::SystemTime::UNIX_EPOCH));
                            }
                        }
                    }
                }
                Some(Err(e)) => {
                    debug!("Error walking directory: {}", e);
                }
                None => break,
            }
        }
    }

    // 3. Size-based Eviction
    if limit > 0 && total_size > limit {
        info!(
            "Cache size {} exceeds limit {}. Cleaning up...",
            total_size, limit
        );

        // Sort by modification time (oldest first)
        files.sort_by_key(|a| a.2);

        let mut deleted_count = 0;
        let mut freed_space = 0;

        for (path, size, _) in files {
            if total_size <= limit {
                break;
            }

            if is_protected_now(state, &path).await {
                continue;
            }
            if size > limit {
                info!(
                    "evicting oversized cache file: {:?} size={} limit={}",
                    path, size, limit
                );
            }

            debug!("Deleting old file (size limit): {:?}", path);
            if let Err(e) = tokio::fs::remove_file(&path).await {
                error!("Failed to delete file {:?}: {}", path, e);
            } else {
                total_size = total_size.saturating_sub(size);
                freed_space += size;
                deleted_count += 1;

                if let Some(parent) = path.parent()
                    && let Some(root) = download_dirs.iter().find(|root| path.starts_with(root))
                {
                    remove_empty_parents(parent, root).await;
                }
            }
        }

        info!(
            "Cleaned up {} files, freed {} bytes. New size: {}",
            deleted_count, freed_space, total_size
        );
    }

    Ok(())
}

async fn active_protected_paths(state: &Arc<AppState>) -> HashSet<std::path::PathBuf> {
    let mut protected_paths = HashSet::new();
    for (root, engines) in [
        (
            state.engine.download_dir.clone(),
            state.engine.get_all_statistics().await,
        ),
        (
            state.download_engine.download_dir.clone(),
            state.download_engine.get_all_statistics().await,
        ),
    ] {
        for (_, stats) in engines {
            if !stats.files.is_empty() {
                for file in stats.files {
                    protected_paths.insert(root.join(&file.path));
                }
            } else {
                protected_paths.insert(root.join(&stats.name));
            }
        }
    }
    protected_paths
}

async fn is_protected_now(state: &Arc<AppState>, candidate: &Path) -> bool {
    let protected = active_protected_paths(state).await;
    protected.contains(candidate)
        || protected
            .iter()
            .any(|protected_path| candidate.starts_with(protected_path))
}

async fn remove_empty_parents(mut dir: &std::path::Path, root: &std::path::Path) {
    while dir != root {
        if tokio::fs::remove_dir(dir).await.is_err() {
            break;
        }
        let Some(parent) = dir.parent() else {
            break;
        };
        dir = parent;
    }
}

#[derive(serde::Serialize)]
pub struct CacheFileEntry {
    pub path: String,
    #[serde(rename = "sizeBytes")]
    pub size_bytes: u64,
    #[serde(rename = "modifiedAt")]
    pub modified_at: u64,
}

#[derive(serde::Serialize)]
pub struct CacheSummary {
    #[serde(rename = "totalBytes")]
    pub total_bytes: u64,
    #[serde(rename = "limitBytes")]
    pub limit_bytes: u64,
    #[serde(rename = "fileCount")]
    pub file_count: usize,
    #[serde(rename = "largestFiles")]
    pub largest_files: Vec<CacheFileEntry>,
}

#[derive(serde::Deserialize)]
pub struct PurgeCacheRequest {
    pub path: String,
}

pub async fn get_cache_summary(
    axum::extract::State(state): axum::extract::State<AppState>,
) -> impl IntoResponse {
    let limit_bytes = state.settings.read().await.cache_size.max(0.0) as u64;
    let root = state.engine.download_dir.clone();
    let mut total_bytes = 0u64;
    let mut file_count = 0usize;
    let mut entries_list = Vec::new();
    if root.exists() {
        for entry in walkdir::WalkDir::new(&root).into_iter().flatten() {
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            if path.components().any(|c| c.as_os_str() == ".metadata") {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let size_bytes = meta.len();
            let modified_at = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            total_bytes = total_bytes.saturating_add(size_bytes);
            file_count += 1;
            if let Ok(rel) = path.strip_prefix(&root) {
                entries_list.push(CacheFileEntry {
                    path: rel.to_string_lossy().replace('\\', "/"),
                    size_bytes,
                    modified_at,
                });
            }
        }
    }
    entries_list.sort_by_key(|entry| std::cmp::Reverse(entry.size_bytes));
    entries_list.truncate(10);
    axum::Json(CacheSummary {
        total_bytes,
        limit_bytes,
        file_count,
        largest_files: entries_list,
    })
}

fn validate_relative_cache_path(raw: &str) -> Option<std::path::PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains(':')
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
    {
        return None;
    }
    if trimmed
        .split(['/', '\\'])
        .any(|part| part.is_empty() || part == "." || part == ".." || part == ".metadata")
    {
        return None;
    }
    let path = std::path::Path::new(trimmed);
    if path.is_absolute() {
        return None;
    }
    for component in path.components() {
        match component {
            std::path::Component::Normal(part) => {
                if part == ".metadata" {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some(path.to_path_buf())
}

pub async fn purge_cache_file(
    axum::extract::State(state): axum::extract::State<AppState>,
    axum::Json(payload): axum::Json<PurgeCacheRequest>,
) -> impl IntoResponse {
    use axum::http::StatusCode;
    let Some(rel) = validate_relative_cache_path(&payload.path) else {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({ "error": "Invalid relative cache path" })),
        );
    };
    let root = match std::fs::canonicalize(&state.engine.download_dir) {
        Ok(root) => root,
        Err(_) => {
            return (
                StatusCode::NOT_FOUND,
                axum::Json(serde_json::json!({ "error": "Cache directory not found" })),
            );
        }
    };
    let target = match std::fs::canonicalize(root.join(&rel)) {
        Ok(target) => target,
        Err(_) => {
            return (
                StatusCode::NOT_FOUND,
                axum::Json(serde_json::json!({ "error": "Cached file not found" })),
            );
        }
    };
    if !target.starts_with(&root) || !target.is_file() {
        return (
            StatusCode::FORBIDDEN,
            axum::Json(serde_json::json!({ "error": "Path escapes cache root" })),
        );
    }
    for (_, stats) in state.engine.get_all_statistics().await {
        for file in stats.files {
            if let Ok(active_path) = std::fs::canonicalize(root.join(&file.path))
                && active_path == target
            {
                return (
                    StatusCode::CONFLICT,
                    axum::Json(serde_json::json!({ "error": "File is currently in use" })),
                );
            }
        }
    }
    let freed_bytes = std::fs::metadata(&target).map(|m| m.len()).unwrap_or(0);
    if let Err(error) = tokio::fs::remove_file(&target).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            axum::Json(serde_json::json!({ "error": error.to_string() })),
        );
    }
    if let Some(parent) = target.parent() {
        remove_empty_parents(parent, &root).await;
    }
    (
        StatusCode::OK,
        axum::Json(serde_json::json!({ "freedBytes": freed_bytes })),
    )
}

use axum::response::IntoResponse;

#[cfg(test)]
mod tests {
    use super::validate_relative_cache_path;

    #[test]
    fn rejects_traversal_absolute_and_metadata_paths() {
        assert!(validate_relative_cache_path("../secret").is_none());
        assert!(validate_relative_cache_path("show/../../secret").is_none());
        assert!(validate_relative_cache_path("/etc/passwd").is_none());
        assert!(validate_relative_cache_path(r"C:\Windows\System32\cmd.exe").is_none());
        assert!(validate_relative_cache_path("C:/Windows/System32/cmd.exe").is_none());
        assert!(validate_relative_cache_path(r"\\server\share\file.mkv").is_none());
        assert!(validate_relative_cache_path(r"show\..\secret").is_none());
        assert!(validate_relative_cache_path("show/file.mkv:stream").is_none());
        assert!(validate_relative_cache_path(".metadata/foo.meta").is_none());
        assert!(validate_relative_cache_path("").is_none());
        assert!(validate_relative_cache_path("Show/Ep01.mkv").is_some());
    }
}
