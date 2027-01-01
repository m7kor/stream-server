use anyhow::{Context, Result};
use std::error::Error;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::Duration;
use tracing::{error, info, warn};

const JELLYFIN_FFMPEG_DIR_URL: &str =
    "https://repo.jellyfin.org/files/ffmpeg/windows/latest-7.x/win64/";
const POINTER_URL: &str =
    "https://repo.jellyfin.org/files/ffmpeg/windows/latest-7.x/win64/win64-clang-gpl.txt";
const MAX_POINTER_BYTES: usize = 64 * 1024;
const MAX_CHECKSUM_BYTES: usize = 4 * 1024;
const MAX_FFMPEG_ZIP_BYTES: usize = 512 * 1024 * 1024;

static FFMPEG_BIN_DIR: OnceLock<PathBuf> = OnceLock::new();

/// Returns the ffmpeg executable to spawn. Prefers a discovered/managed binary
/// instead of mutating the process-wide PATH (unsafe in a multi-threaded app).
pub fn ffmpeg_binary() -> PathBuf {
    tool_binary("ffmpeg")
}

/// Returns the ffprobe executable to spawn.
pub fn ffprobe_binary() -> PathBuf {
    tool_binary("ffprobe")
}

fn tool_binary(name: &str) -> PathBuf {
    if let Some(dir) = FFMPEG_BIN_DIR.get() {
        let candidate = if cfg!(windows) {
            dir.join(format!("{name}.exe"))
        } else {
            dir.join(name)
        };
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from(name)
}

fn remember_bin_dir(bin_dir: &Path) {
    let _ = FFMPEG_BIN_DIR.set(bin_dir.to_path_buf());
    set_managed_ffmpeg_dir(bin_dir);
}

/// Points both the server helpers and the enginefs HLS/subtitle pipeline at
/// the same FFmpeg/FFprobe executables. Without this, auto-installed FFmpeg on
/// Windows would work for server probes but enginefs would still look for
/// `ffmpeg` on `PATH` and fail transcoding.
pub(crate) fn set_managed_ffmpeg_dir(bin_dir: &Path) {
    let (ffmpeg, ffprobe) = if cfg!(windows) {
        (bin_dir.join("ffmpeg.exe"), bin_dir.join("ffprobe.exe"))
    } else {
        (bin_dir.join("ffmpeg"), bin_dir.join("ffprobe"))
    };
    enginefs::set_ffmpeg_binary(ffmpeg);
    enginefs::set_ffprobe_binary(ffprobe);
}

#[derive(Debug)]
pub struct MissingFfmpegError {
    details: String,
}

impl MissingFfmpegError {
    fn new(details: impl Into<String>) -> Self {
        Self {
            details: details.into(),
        }
    }

    pub fn details(&self) -> &str {
        &self.details
    }
}

impl fmt::Display for MissingFfmpegError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.details)
    }
}

impl Error for MissingFfmpegError {}

/// Orchestrate the setup: check, download, verify, extract, configure path.
pub async fn setup_ffmpeg() -> Result<()> {
    if ffmpeg_tools_available() {
        info!("FFmpeg and FFprobe are already available in PATH.");
        return Ok(());
    }

    if !cfg!(target_os = "windows") {
        return Err(MissingFfmpegError::new(
            "FFmpeg and FFprobe were not found in PATH. Install FFmpeg and restart Stream Server.",
        )
        .into());
    }

    info!("FFmpeg not found. Attempting auto-download...");

    let install_dirs = install_dir_candidates();

    // Check if we already installed it but it's just not in PATH
    for install_dir in &install_dirs {
        let bin_dir = install_dir.join("bin");
        if ffmpeg_tools_exist(&bin_dir) {
            info!(
                "FFmpeg binaries found in {:?}, registering managed binary path.",
                bin_dir
            );
            remember_bin_dir(&bin_dir);
            return Ok(());
        }
    }

    let install_dir = select_writable_install_dir(&install_dirs).map_err(|err| {
        MissingFfmpegError::new(format!(
            "FFmpeg and FFprobe were not found, and Stream Server could not find a writable install directory for automatic setup: {err}"
        ))
    })?;
    let bin_dir = install_dir.join("bin");

    match download_and_install(&install_dir).await {
        Ok(_) => {
            info!("FFmpeg installed successfully to {:?}", install_dir);
            remember_bin_dir(&bin_dir);
            Ok(())
        }
        Err(e) => {
            error!(
                "Failed to auto-download FFmpeg: {}. Transcoding may fail.",
                e
            );
            Err(MissingFfmpegError::new(format!(
                "FFmpeg and FFprobe were not found, and automatic FFmpeg setup failed: {e}"
            ))
            .into())
        }
    }
}

fn install_dir_candidates() -> Vec<PathBuf> {
    let mut dirs = Vec::new();

    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(parent) = exe_path.parent() {
            dirs.push(parent.join("tools").join("ffmpeg"));
        } else {
            warn!("Could not determine executable parent directory for FFmpeg install");
        }
    } else {
        warn!("Could not determine executable path for FFmpeg install");
    }

    if let Some(data_dir) = dirs::data_local_dir() {
        dirs.push(data_dir.join("stremio-server").join("tools").join("ffmpeg"));
    }

    if let Some(cache_dir) = dirs::cache_dir() {
        dirs.push(
            cache_dir
                .join("stremio-server")
                .join("tools")
                .join("ffmpeg"),
        );
    }

    dedupe_paths(dirs)
}

fn dedupe_paths(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut deduped = Vec::new();
    for path in paths {
        if !deduped.iter().any(|existing| existing == &path) {
            deduped.push(path);
        }
    }
    deduped
}

fn select_writable_install_dir(candidates: &[PathBuf]) -> Result<PathBuf> {
    let mut failures = Vec::new();

    for candidate in candidates {
        match ensure_writable_dir(candidate) {
            Ok(()) => return Ok(candidate.clone()),
            Err(err) => {
                warn!(
                    install_dir = %candidate.display(),
                    error = %err,
                    "FFmpeg install directory is not writable; trying next candidate"
                );
                failures.push(format!("{} ({})", candidate.display(), err));
            }
        }
    }

    Err(anyhow::anyhow!(
        "No writable FFmpeg install directory found. Tried: {}",
        failures.join(", ")
    ))
}

fn ensure_writable_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| {
        format!(
            "Failed to create FFmpeg install directory {}",
            dir.display()
        )
    })?;

    let probe_path = dir.join(format!(".write-test-{}.tmp", std::process::id()));
    std::fs::write(&probe_path, b"write test").with_context(|| {
        format!(
            "Failed to write to FFmpeg install directory {}",
            dir.display()
        )
    })?;
    let _ = std::fs::remove_file(probe_path);

    Ok(())
}

pub fn ffmpeg_tools_available() -> bool {
    command_available(&ffmpeg_binary()) && command_available(&ffprobe_binary())
}

fn command_available(command: &Path) -> bool {
    let mut cmd = Command::new(command);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.arg("-version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn ffmpeg_tools_exist(bin_dir: &Path) -> bool {
    bin_dir.join("ffmpeg.exe").exists() && bin_dir.join("ffprobe.exe").exists()
}

async fn download_and_install(install_dir: &Path) -> Result<()> {
    let temp_dir = tempfile::Builder::new().prefix("ffmpeg_dl").tempdir()?;
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(300))
        .build()?;

    info!("Fetching Jellyfin FFmpeg pointer from {}...", POINTER_URL);
    let pointer_response = client.get(POINTER_URL).send().await?.error_for_status()?;
    let pointer_bytes = crate::net_security::read_body_limited(pointer_response, MAX_POINTER_BYTES)
        .await
        .map_err(|err| anyhow::anyhow!(err.message))?;
    let pointer_text = String::from_utf8_lossy(&pointer_bytes);
    let zip_filename = pointer_text.trim();
    if zip_filename.is_empty()
        || !zip_filename.ends_with(".zip")
        || zip_filename.contains('/')
        || zip_filename.contains('\\')
        || zip_filename.contains("..")
    {
        return Err(anyhow::anyhow!(
            "Invalid zip filename in pointer file: '{}'",
            zip_filename
        ));
    }

    let zip_url = format!("{}{}", JELLYFIN_FFMPEG_DIR_URL, zip_filename);
    let sha_url = format!("{}.sha256sum", zip_url);
    let zip_path = temp_dir.path().join("ffmpeg.zip");

    info!("Downloading Jellyfin FFmpeg from {}...", zip_url);
    let sha_response = client
        .get(&sha_url)
        .send()
        .await
        .with_context(|| format!("Failed to fetch FFmpeg checksum from {sha_url}"))?
        .error_for_status()
        .context("FFmpeg checksum file unavailable; refusing unverified binary download")?;
    let sha_bytes = crate::net_security::read_body_limited(sha_response, MAX_CHECKSUM_BYTES)
        .await
        .map_err(|err| anyhow::anyhow!(err.message))?;
    let sha_body = String::from_utf8_lossy(&sha_bytes);
    let expected_sha256 = sha_body
        .split_whitespace()
        .next()
        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| anyhow::anyhow!("Invalid SHA-256 checksum manifest for {zip_filename}"))?
        .to_ascii_lowercase();

    let zip_bytes = download_file(&client, &zip_url, MAX_FFMPEG_ZIP_BYTES)
        .await
        .context("Failed to download zip")?;

    if !crate::net_security::verify_bytes_sha256(&zip_bytes, &expected_sha256) {
        return Err(anyhow::anyhow!(
            "SHA-256 verification failed for {zip_filename}; aborting FFmpeg install"
        ));
    }
    std::fs::write(&zip_path, &zip_bytes)?;
    drop(zip_bytes);

    info!("Extracting...");
    extract_ffmpeg(&zip_path, install_dir)?;

    Ok(())
}

async fn download_file(client: &reqwest::Client, url: &str, max_bytes: usize) -> Result<Vec<u8>> {
    let response = client.get(url).send().await?.error_for_status()?;
    let bytes = crate::net_security::read_body_limited(response, max_bytes)
        .await
        .map_err(|err| anyhow::anyhow!(err.message))?;
    Ok(bytes)
}

fn extract_ffmpeg(zip_path: &Path, target_dir: &Path) -> Result<()> {
    let file = std::fs::File::open(zip_path)?;
    let mut archive = zip::ZipArchive::new(file)?;

    std::fs::create_dir_all(target_dir)?;

    let mut extracted_ffmpeg = false;
    let mut extracted_ffprobe = false;

    const MAX_FFMPEG_ENTRY_BYTES: u64 = 256 * 1024 * 1024;
    for i in 0..archive.len() {
        let mut file = archive.by_index(i)?;
        if file.is_symlink() || !file.is_file() {
            continue;
        }
        let Some(path) = file.enclosed_name() else {
            continue;
        };
        if let Some(file_name) = path.file_name() {
            let file_name_str = file_name.to_string_lossy();

            // Check if it's an executable or library we want to extract
            let is_target_file = file_name_str == "ffmpeg.exe"
                || file_name_str == "ffprobe.exe"
                || file_name_str.ends_with(".dll");

            // Or if it was inside a bin/ directory in the archive
            let is_in_bin = path.components().any(|c| c.as_os_str() == "bin");

            if is_target_file || is_in_bin {
                let dest_path = target_dir.join("bin").join(file_name);
                if let Some(parent) = dest_path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let mut outfile = std::fs::File::create(&dest_path)?;
                let mut limited = std::io::Read::take(&mut file, MAX_FFMPEG_ENTRY_BYTES + 1);
                let copied = std::io::copy(&mut limited, &mut outfile)?;
                if copied > MAX_FFMPEG_ENTRY_BYTES {
                    drop(outfile);
                    let _ = std::fs::remove_file(&dest_path);
                    anyhow::bail!(
                        "FFmpeg archive entry {} exceeds maximum allowed size",
                        file_name_str
                    );
                }

                if file_name_str == "ffmpeg.exe" {
                    extracted_ffmpeg = true;
                } else if file_name_str == "ffprobe.exe" {
                    extracted_ffprobe = true;
                }
            }
        }
    }

    if extracted_ffmpeg && extracted_ffprobe {
        Ok(())
    } else {
        Err(anyhow::anyhow!(
            "FFmpeg archive did not contain required binaries: ffmpeg={}, ffprobe={}",
            extracted_ffmpeg,
            extracted_ffprobe
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore]
    async fn test_download_and_install_jellyfin_ffmpeg() {
        let temp_dir = tempfile::tempdir().unwrap();
        let install_dir = temp_dir.path().join("ffmpeg_install");
        let result = download_and_install(&install_dir).await;
        assert!(
            result.is_ok(),
            "Failed to download and install: {:?}",
            result
        );

        let bin_dir = install_dir.join("bin");
        assert!(bin_dir.join("ffmpeg.exe").exists(), "ffmpeg.exe not found");
        assert!(
            bin_dir.join("ffprobe.exe").exists(),
            "ffprobe.exe not found"
        );
    }
}
