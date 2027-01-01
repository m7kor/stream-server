use anyhow::Result;
use async_trait::async_trait;
use std::path::Path;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeek};

pub mod bridge;
pub mod cache;
pub mod nzb;
pub mod rar;
pub mod sevenz;
pub mod tar;
pub mod tgz;
pub mod zip;

/// Represents a file inside an archive
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ArchiveEntry {
    pub path: String, // Internal path in archive
    pub size: u64,
    pub is_dir: bool,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ArchiveSession {
    pub path: std::path::PathBuf,
    pub selected_file: Option<String>,
    pub created: std::time::Instant,
    /// Keeps a downloaded temp archive alive for the lifetime of this session
    /// and automatically removes it from disk when evicted or dropped.
    pub _temp_file: Option<std::sync::Arc<tempfile::NamedTempFile>>,
}

/// Configuration for archive caching behavior
#[derive(Debug, Clone)]
pub struct CacheConfig {
    /// Directory where cache files should be written
    pub cache_dir: Option<std::path::PathBuf>,
    /// Maximum cache size in bytes (0 = disabled)
    pub _cache_size: u64,
}

impl CacheConfig {
    /// Get the cache directory, falling back to system temp if not configured
    pub fn get_dir_or_temp(&self) -> std::path::PathBuf {
        self.cache_dir.clone().unwrap_or_else(std::env::temp_dir)
    }
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            cache_dir: None,
            _cache_size: 10 * 1024 * 1024 * 1024, // 10GB default
        }
    }
}

/// Helper to identify if a path is a supported archive
pub fn is_archive(path: &Path) -> bool {
    if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
        let ext = ext.to_lowercase();
        // Check compound extension for .tar.gz
        if ext == "gz"
            && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
            && stem.to_lowercase().ends_with(".tar")
        {
            return true;
        }
        return matches!(ext.as_str(), "zip" | "rar" | "7z" | "tar" | "tgz" | "nzb");
    }
    false
}

/// Helper to identify if a path is a split archive part (e.g. .part01.rar)
/// Returns (base_name, part_number) if it is.
#[allow(dead_code)]
pub fn is_split_archive_part(path: &Path) -> Option<(String, u32)> {
    if let Some(_file_name) = path.file_stem().and_then(|s| s.to_str()) {
        // Regex-like check for .partXXX or .rXX
        // Simple heuristic: ends with .part\d+
        // TODO: Implement robust split detection
    }
    None
}

/// Trait combining AsyncRead, AsyncSeek, Send, Sync, and Unpin for trait objects
pub trait AsyncSeekableReader: AsyncRead + AsyncSeek + Unpin + Send {}
impl<T: AsyncRead + AsyncSeek + Unpin + Send> AsyncSeekableReader for T {}

/// Trait for Archive implementations
#[async_trait]
pub trait ArchiveReader: Send + Sync {
    /// List all files in the archive
    async fn list_files(&self) -> Result<Vec<ArchiveEntry>>;

    /// Open a stream for a specific file inside the archive
    async fn open_file(&self, path: &str) -> Result<Box<dyn AsyncSeekableReader>>;
}

pub async fn get_archive_reader(path: &Path) -> Result<Box<dyn ArchiveReader>> {
    get_archive_reader_with_config(path, CacheConfig::default()).await
}

/// Create an archive reader with custom cache configuration
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ArchiveKind {
    Zip,
    Rar,
    SevenZ,
    Tar,
    Tgz,
    Nzb,
}

/// Detects the archive format from the file's leading bytes, falling back to
/// the path extension. Content sniffing is required for downloaded archives
/// stored in extension-less temporary files and for endpoints that do not end
/// their URLs with a filename (e.g. `download?id=...`).
async fn detect_archive_kind(path: &Path) -> Option<ArchiveKind> {
    let mut head = [0u8; 512];
    let read = match tokio::fs::File::open(path).await {
        Ok(mut file) => file.read(&mut head).await.unwrap_or(0),
        Err(_) => 0,
    };
    let head = &head[..read];

    if head.starts_with(b"PK\x03\x04")
        || head.starts_with(b"PK\x05\x06")
        || head.starts_with(b"PK\x07\x08")
    {
        return Some(ArchiveKind::Zip);
    }
    if head.starts_with(b"Rar!\x1a\x07") {
        return Some(ArchiveKind::Rar);
    }
    if head.starts_with(b"7z\xbc\xaf\x27\x1c") {
        return Some(ArchiveKind::SevenZ);
    }
    if head.starts_with(&[0x1f, 0x8b]) {
        return Some(ArchiveKind::Tgz);
    }
    if head.len() >= 262 && &head[257..262] == b"ustar" {
        return Some(ArchiveKind::Tar);
    }

    let lower = path.to_string_lossy().to_lowercase();
    if lower.ends_with(".zip") {
        Some(ArchiveKind::Zip)
    } else if lower.ends_with(".rar") {
        Some(ArchiveKind::Rar)
    } else if lower.ends_with(".7z") {
        Some(ArchiveKind::SevenZ)
    } else if lower.ends_with(".tar") {
        Some(ArchiveKind::Tar)
    } else if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        Some(ArchiveKind::Tgz)
    } else if lower.ends_with(".nzb") {
        Some(ArchiveKind::Nzb)
    } else {
        None
    }
}

pub async fn get_archive_reader_with_config(
    path: &Path,
    cache_config: CacheConfig,
) -> Result<Box<dyn ArchiveReader>> {
    let Some(kind) = detect_archive_kind(path).await else {
        tracing::info!("Normal file detected (not an archive): {:?}", path);
        return Err(anyhow::anyhow!(
            "Unsupported archive type: {:?}",
            path.extension()
        ));
    };
    tracing::info!("Archive detected: {:?} at {:?}", kind, path);
    match kind {
        ArchiveKind::Zip => Ok(Box::new(zip::ZipHandler::new(path.to_path_buf()))),
        ArchiveKind::Rar => Ok(Box::new(rar::RarHandler::new_with_config(
            path.to_path_buf(),
            cache_config,
        ))),
        ArchiveKind::SevenZ => Ok(Box::new(sevenz::SevenZHandler::new_with_config(
            path.to_path_buf(),
            cache_config,
        ))),
        ArchiveKind::Tar => Ok(Box::new(tar::TarHandler::new(path.to_path_buf()))),
        ArchiveKind::Tgz => Ok(Box::new(tgz::TgzHandler::new(path.to_path_buf()))),
        ArchiveKind::Nzb => Ok(Box::new(nzb::NzbHandler::new(path.to_path_buf()))),
    }
}

pub fn get_archive_reader_from_stream(
    reader: Box<dyn AsyncSeekableReader>,
    extension: &str,
) -> Result<Box<dyn ArchiveReader>> {
    let ext = extension.trim_start_matches('.').to_lowercase();
    if ext == "zip" {
        Ok(Box::new(zip::ZipHandler::new_with_reader(reader)))
    } else if ext == "7z" {
        Ok(Box::new(sevenz::SevenZHandler::new_with_reader(reader)))
    } else {
        Err(anyhow::anyhow!(
            "Unsupported archive type for streaming: .{}",
            ext
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn detects_archive_formats_from_magic_without_extension() {
        let dir = tempfile::tempdir().unwrap();
        let cases: [(&str, &[u8], ArchiveKind); 5] = [
            ("upload.tmp", b"PK\x03\x04rest", ArchiveKind::Zip),
            ("upload.tmp", b"Rar!\x1a\x07\x01\x00rest", ArchiveKind::Rar),
            (
                "upload.tmp",
                b"7z\xbc\xaf\x27\x1c\x00\x04rest",
                ArchiveKind::SevenZ,
            ),
            ("upload.tmp", &[0x1f, 0x8b, 0x08, 0x00], ArchiveKind::Tgz),
            ("upload.tmp", &[0u8; 257], ArchiveKind::Tar),
        ];

        for (index, (name, bytes, expected)) in cases.into_iter().enumerate() {
            let path = dir.path().join(format!("{index}-{name}"));
            let mut content = bytes.to_vec();
            if expected == ArchiveKind::Tar {
                content = vec![0u8; 512];
                content[257..262].copy_from_slice(b"ustar");
            }
            std::fs::write(&path, content).unwrap();
            assert_eq!(detect_archive_kind(&path).await, Some(expected));
        }

        let unknown = dir.path().join("random.bin");
        std::fs::write(&unknown, b"plain text").unwrap();
        assert_eq!(detect_archive_kind(&unknown).await, None);
    }
}
