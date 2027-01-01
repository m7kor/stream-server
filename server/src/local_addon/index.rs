use crate::local_addon::parser::VideoMetadata;
use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, RwLock};

#[derive(Debug, Clone)]
pub struct IndexItem {
    pub id: String, // local:ttXXXXXX or file path hash if unknown
    pub imdb_id: Option<String>,
    pub metadata: VideoMetadata,
    pub path: String,
    pub info_hash: Option<String>,
    pub file_idx: Option<usize>,
}

#[derive(Clone)]
pub struct LocalIndex {
    // Map IMDB ID -> List of Files (VideoMetadata + Path)
    // Helps aggregating episodes for a series
    pub items: Arc<RwLock<HashMap<String, Vec<IndexItem>>>>,
    // Quick lookup for Path -> ID (to avoid re-indexing)
    pub path_map: Arc<RwLock<HashMap<String, String>>>,
    // Registered local archive files: opaque key -> absolute path. Only paths
    // discovered by the scanner can be streamed through the archive endpoint.
    pub archives: Arc<RwLock<HashMap<String, String>>>,
}

impl LocalIndex {
    pub fn new() -> Self {
        Self {
            items: Arc::new(RwLock::new(HashMap::new())),
            path_map: Arc::new(RwLock::new(HashMap::new())),
            archives: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn register_archive(&self, path: &str) -> String {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        path.hash(&mut hasher);
        let key = format!("{:016x}", hasher.finish());
        self.archives
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(key.clone(), path.to_owned());
        key
    }

    pub fn insert(&self, mut item: IndexItem) {
        let mut items = self
            .items
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let key = if !item.id.is_empty() {
            item.id.clone()
        } else if let Some(ref imdb) = item.imdb_id {
            format!("local:{}", imdb)
        } else {
            // Fallback for non-identified items: Hash the path to be deterministic!
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            item.path.hash(&mut hasher);
            format!("local:{}", hasher.finish())
        };

        item.id = key.clone();

        items.entry(key.clone()).or_default().push(item.clone());

        let mut paths = self
            .path_map
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        paths.insert(item.path.clone(), key);
    }
}

use std::hash::Hasher;
