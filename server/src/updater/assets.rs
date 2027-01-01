use super::{
    error::{UpdateError, UpdateErrorKind},
    github::GitHubAsset,
};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, path::Path};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const SERVER_WINDOWS_ASSET_NAME: &str = "stream-server-windows-amd64.exe";
pub const STREMIO_RUNTIME_WINDOWS_ASSET_NAME: &str = "stremio-runtime-windows-amd64.exe";
pub const UPDATER_WINDOWS_ASSET_NAME: &str = "stream-server-updater-windows-amd64.exe";
pub const CHECKSUMS_ASSET_NAME: &str = "SHA256SUMS.txt";
pub const CHECKSUMS_SIG_ASSET_NAME: &str = "SHA256SUMS.txt.sig";
pub const MSI_ASSET_NAME: &str = "stream-server-windows-amd64.msi";
pub const MAX_ASSET_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_CHECKSUM_BYTES: usize = 1024 * 1024;
pub const MAX_SIGNATURE_BYTES: usize = 1024;
/// Optional build-time Ed25519 public key (64 hex chars) used to verify
/// `SHA256SUMS.txt.sig` detached signatures over `SHA256SUMS.txt`.
pub const UPDATE_SIGNING_PUBLIC_KEY: Option<&str> = option_env!("STREMIO_UPDATE_PUBLIC_KEY");

pub fn is_safe_asset_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && !name.chars().any(|c| c.is_control() || c == ':')
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseAssetInfo {
    pub name: String,
    pub download_url: String,
    pub size: u64,
}

impl From<&GitHubAsset> for ReleaseAssetInfo {
    fn from(asset: &GitHubAsset) -> Self {
        Self {
            name: asset.name.clone(),
            download_url: asset.browser_download_url.clone(),
            size: asset.size,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequiredAssets {
    pub server: ReleaseAssetInfo,
    pub runtime: ReleaseAssetInfo,
    pub updater: ReleaseAssetInfo,
    pub checksums: ReleaseAssetInfo,
    pub checksums_sig: Option<ReleaseAssetInfo>,
    pub msi: Option<ReleaseAssetInfo>,
}

pub fn select_required_assets(assets: &[GitHubAsset]) -> Result<RequiredAssets, UpdateError> {
    let server = find_asset(assets, SERVER_WINDOWS_ASSET_NAME)?;
    let runtime = find_asset(assets, STREMIO_RUNTIME_WINDOWS_ASSET_NAME)?;
    let updater = find_asset(assets, UPDATER_WINDOWS_ASSET_NAME)?;
    let checksums = find_asset(assets, CHECKSUMS_ASSET_NAME)?;
    let checksums_sig = assets
        .iter()
        .find(|asset| asset.name == CHECKSUMS_SIG_ASSET_NAME)
        .map(ReleaseAssetInfo::from);
    let msi = assets
        .iter()
        .find(|asset| asset.name == MSI_ASSET_NAME)
        .map(ReleaseAssetInfo::from);
    for asset in [&server, &runtime, &updater, &checksums]
        .into_iter()
        .chain(checksums_sig.iter())
        .chain(msi.iter())
    {
        if !is_safe_asset_name(&asset.name) {
            return Err(UpdateError::invalid_release(format!(
                "release asset name is not allowed: {}",
                asset.name
            )));
        }
    }

    Ok(RequiredAssets {
        server,
        runtime,
        updater,
        checksums,
        checksums_sig,
        msi,
    })
}

fn find_asset(assets: &[GitHubAsset], name: &str) -> Result<ReleaseAssetInfo, UpdateError> {
    assets
        .iter()
        .find(|asset| asset.name == name)
        .map(ReleaseAssetInfo::from)
        .ok_or_else(|| {
            UpdateError::invalid_release(format!("release is missing required asset {name}"))
        })
}

pub fn parse_sha256sums(text: &str) -> HashMap<String, String> {
    let mut checksums = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        if let Some((left, right)) = line.split_once("  ") {
            let hash = left.trim();
            let name = right.trim().trim_start_matches('*');
            if is_sha256(hash) && !name.is_empty() {
                checksums.insert(name.to_string(), hash.to_ascii_lowercase());
                continue;
            }
        }

        if let Some((left, hash)) = line.split_once('=') {
            let left = left.trim();
            let hash = hash.trim();
            if left.starts_with("SHA256(") && left.ends_with(')') && is_sha256(hash) {
                let name = &left["SHA256(".len()..left.len() - 1];
                checksums.insert(name.to_string(), hash.to_ascii_lowercase());
            }
        }
    }
    checksums
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub async fn fetch_checksum_text(
    client: &reqwest::Client,
    asset: &ReleaseAssetInfo,
) -> Result<String, UpdateError> {
    let response = client
        .get(&asset.download_url)
        .send()
        .await?
        .error_for_status()?;
    if response
        .content_length()
        .is_some_and(|len| len > MAX_CHECKSUM_BYTES as u64)
    {
        return Err(UpdateError::invalid_release(
            "checksum manifest exceeds maximum size",
        ));
    }
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if body.len().saturating_add(chunk.len()) > MAX_CHECKSUM_BYTES {
            return Err(UpdateError::invalid_release(
                "checksum manifest exceeds maximum size",
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

pub async fn download_asset(
    client: &reqwest::Client,
    asset: &ReleaseAssetInfo,
    dest: &Path,
) -> Result<(), UpdateError> {
    if !is_safe_asset_name(&asset.name) {
        return Err(UpdateError::invalid_release(format!(
            "release asset name is not allowed: {}",
            asset.name
        )));
    }
    if let Some(parent) = dest.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }

    let response = client
        .get(&asset.download_url)
        .send()
        .await?
        .error_for_status()?;
    if response
        .content_length()
        .is_some_and(|len| len > MAX_ASSET_BYTES)
    {
        return Err(UpdateError::invalid_release(format!(
            "asset {} exceeds maximum download size",
            asset.name
        )));
    }
    let mut stream = response.bytes_stream();
    let mut file = tokio::fs::File::create(dest).await?;
    let mut total: u64 = 0;

    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        total = total.saturating_add(chunk.len() as u64);
        if total > MAX_ASSET_BYTES {
            let _ = tokio::fs::remove_file(dest).await;
            return Err(UpdateError::invalid_release(format!(
                "asset {} exceeds maximum download size",
                asset.name
            )));
        }
        file.write_all(&chunk).await?;
    }
    file.flush().await?;
    drop(file);
    if asset.size > 0 && total != asset.size {
        let _ = tokio::fs::remove_file(dest).await;
        return Err(UpdateError::invalid_release(format!(
            "asset {} size mismatch: expected {}, received {}",
            asset.name, asset.size, total
        )));
    }
    Ok(())
}

pub async fn sha256_file(path: &Path) -> Result<String, UpdateError> {
    let mut file = tokio::fs::File::open(path).await?;
    if file.metadata().await?.len() > MAX_ASSET_BYTES {
        return Err(UpdateError::invalid_release(
            "asset exceeds maximum checksum size",
        ));
    }
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let read = file.read(&mut buffer).await?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > MAX_ASSET_BYTES {
            return Err(UpdateError::invalid_release(
                "asset exceeds maximum checksum size",
            ));
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub async fn fetch_signature_text(
    client: &reqwest::Client,
    asset: &ReleaseAssetInfo,
) -> Result<String, UpdateError> {
    let response = client
        .get(&asset.download_url)
        .send()
        .await?
        .error_for_status()?;
    if response
        .content_length()
        .is_some_and(|len| len > MAX_SIGNATURE_BYTES as u64)
    {
        return Err(UpdateError::invalid_release(
            "release signature exceeds maximum size",
        ));
    }
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if body.len().saturating_add(chunk.len()) > MAX_SIGNATURE_BYTES {
            return Err(UpdateError::invalid_release(
                "release signature exceeds maximum size",
            ));
        }
        body.extend_from_slice(&chunk);
    }
    String::from_utf8(body)
        .map_err(|_| UpdateError::invalid_release("release signature is not valid UTF-8"))
}

pub fn verify_ed25519_signature(
    message: &[u8],
    signature_hex: &str,
    public_key_hex: &str,
) -> Result<(), UpdateError> {
    let public_key = hex::decode(public_key_hex.trim())
        .map_err(|_| UpdateError::invalid_release("update signing public key is not valid hex"))?;
    if public_key.len() != 32 {
        return Err(UpdateError::invalid_release(
            "update signing public key must be 32 bytes (64 hex chars)",
        ));
    }
    let signature = hex::decode(signature_hex.trim())
        .map_err(|_| UpdateError::invalid_release("release signature is not valid hex"))?;
    if signature.len() != 64 {
        return Err(UpdateError::invalid_release(
            "release Ed25519 signature must be 64 bytes (128 hex chars)",
        ));
    }
    let key = ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &public_key);
    key.verify(message, &signature).map_err(|_| {
        UpdateError::invalid_release("Ed25519 signature verification failed for SHA256SUMS.txt")
    })
}

pub async fn verify_file_checksum(
    asset: &ReleaseAssetInfo,
    path: &Path,
    checksums: &HashMap<String, String>,
) -> Result<String, UpdateError> {
    let expected = checksums.get(&asset.name).ok_or_else(|| {
        UpdateError::new(
            UpdateErrorKind::InvalidRelease,
            format!("checksum file does not contain {}", asset.name),
        )
    })?;
    let actual = sha256_file(path).await?;
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(UpdateError::new(
            UpdateErrorKind::InvalidRelease,
            format!(
                "checksum mismatch for {}: expected {}, got {}",
                asset.name, expected, actual
            ),
        ));
    }
    Ok(actual)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gh_asset(name: &str) -> GitHubAsset {
        GitHubAsset {
            name: name.to_string(),
            browser_download_url: format!("https://example.test/{name}"),
            size: 1,
        }
    }

    #[test]
    fn asset_selector_requires_all_windows_assets() {
        let assets = vec![
            gh_asset(SERVER_WINDOWS_ASSET_NAME),
            gh_asset(STREMIO_RUNTIME_WINDOWS_ASSET_NAME),
            gh_asset(CHECKSUMS_ASSET_NAME),
        ];

        let err = select_required_assets(&assets).unwrap_err();
        assert!(err.to_string().contains(UPDATER_WINDOWS_ASSET_NAME));
    }

    #[test]
    fn parses_sha256sum_file() {
        let hash = "a".repeat(64);
        let text = format!("{hash}  {SERVER_WINDOWS_ASSET_NAME}\n");
        let parsed = parse_sha256sums(&text);
        assert_eq!(
            parsed.get(SERVER_WINDOWS_ASSET_NAME),
            Some(&hash.to_ascii_lowercase())
        );
    }

    #[test]
    fn ed25519_signature_verification_rejects_tampering() {
        use ring::{
            rand::SystemRandom,
            signature::{Ed25519KeyPair, KeyPair},
        };

        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_hex = hex::encode(kp.public_key().as_ref());
        let msg = b"test SHA256SUMS.txt content\n";
        let sig_hex = hex::encode(kp.sign(msg).as_ref());

        assert!(verify_ed25519_signature(msg, &sig_hex, &pub_hex).is_ok());
        assert!(verify_ed25519_signature(b"tampered", &sig_hex, &pub_hex).is_err());
        assert!(verify_ed25519_signature(msg, "bad", &pub_hex).is_err());
    }

    #[tokio::test]
    async fn hash_mismatch_is_rejected() {
        let root =
            std::env::temp_dir().join(format!("stream-server-assets-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join(SERVER_WINDOWS_ASSET_NAME);
        std::fs::write(&path, b"not-the-release-asset").unwrap();

        let asset = ReleaseAssetInfo {
            name: SERVER_WINDOWS_ASSET_NAME.to_string(),
            download_url: "https://example.test/server.exe".to_string(),
            size: 1,
        };
        let mut checksums = HashMap::new();
        checksums.insert(SERVER_WINDOWS_ASSET_NAME.to_string(), "b".repeat(64));

        let err = verify_file_checksum(&asset, &path, &checksums)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("checksum mismatch"));
        let _ = std::fs::remove_dir_all(&root);
    }
}
