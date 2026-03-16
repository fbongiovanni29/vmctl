//! Storage adapters for registry content and upload sessions.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

use async_trait::async_trait;
#[cfg(feature = "azblob")]
use opendal::services::Azblob;
#[cfg(feature = "gcs")]
use opendal::services::Gcs;
#[cfg(feature = "s3")]
use opendal::services::S3;
use opendal::{ErrorKind, Operator};
use sha2::{Digest, Sha256};
use tokio::{fs, io::AsyncWriteExt, sync::RwLock};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct ManifestRecord {
    pub digest: String,
    pub media_type: String,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageError {
    NotFound,
    InvalidDigest,
    QuotaExceeded { limit: usize, current: usize },
    Io(String),
    Remote(String),
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StorageError::NotFound => write!(f, "not found"),
            StorageError::InvalidDigest => write!(f, "invalid digest"),
            StorageError::QuotaExceeded { limit, current } => write!(
                f,
                "storage quota exceeded: limit {} bytes, current {} bytes",
                limit, current
            ),
            StorageError::Io(err) => write!(f, "io error: {err}"),
            StorageError::Remote(err) => write!(f, "remote error: {err}"),
        }
    }
}

impl std::error::Error for StorageError {}

#[async_trait]
pub trait RegistryStorage: Send + Sync {
    async fn get_manifest(
        &self,
        name: &str,
        reference: &str,
    ) -> Result<Option<ManifestRecord>, StorageError>;
    async fn put_manifest(
        &self,
        name: &str,
        reference: &str,
        digest: &str,
        media_type: &str,
        body: Vec<u8>,
    ) -> Result<(), StorageError>;
    async fn list_tags(&self, name: &str) -> Result<Vec<String>, StorageError>;

    async fn get_blob(&self, name: &str, digest: &str) -> Result<Option<Vec<u8>>, StorageError>;
    async fn put_blob(&self, name: &str, digest: &str, body: Vec<u8>) -> Result<(), StorageError>;

    async fn start_upload(&self, name: &str) -> Result<String, StorageError>;
    async fn append_upload(
        &self,
        name: &str,
        upload_id: &str,
        chunk: &[u8],
    ) -> Result<usize, StorageError>;
    async fn upload_len(&self, name: &str, upload_id: &str) -> Result<Option<usize>, StorageError>;
    async fn complete_upload(
        &self,
        name: &str,
        upload_id: &str,
        digest: &str,
        final_chunk: &[u8],
    ) -> Result<usize, StorageError>;
}

pub type DynStorage = Arc<dyn RegistryStorage>;

#[derive(Default)]
pub struct InMemoryStorage {
    manifests: RwLock<HashMap<(String, String), ManifestRecord>>,
    blobs: RwLock<HashMap<(String, String), Vec<u8>>>,
    uploads: RwLock<HashMap<(String, String), Vec<u8>>>,
}

impl InMemoryStorage {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl RegistryStorage for InMemoryStorage {
    async fn get_manifest(
        &self,
        name: &str,
        reference: &str,
    ) -> Result<Option<ManifestRecord>, StorageError> {
        Ok(self
            .manifests
            .read()
            .await
            .get(&(name.to_string(), reference.to_string()))
            .cloned())
    }

    async fn put_manifest(
        &self,
        name: &str,
        reference: &str,
        digest: &str,
        media_type: &str,
        body: Vec<u8>,
    ) -> Result<(), StorageError> {
        self.manifests.write().await.insert(
            (name.to_string(), reference.to_string()),
            ManifestRecord {
                digest: digest.to_string(),
                media_type: media_type.to_string(),
                body,
            },
        );
        Ok(())
    }

    async fn list_tags(&self, name: &str) -> Result<Vec<String>, StorageError> {
        let manifests = self.manifests.read().await;
        let mut tags = manifests
            .keys()
            .filter_map(|(manifest_name, tag)| {
                if manifest_name == name {
                    Some(tag.clone())
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        tags.sort();
        Ok(tags)
    }

    async fn get_blob(&self, name: &str, digest: &str) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(self
            .blobs
            .read()
            .await
            .get(&(name.to_string(), digest.to_string()))
            .cloned())
    }

    async fn put_blob(&self, name: &str, digest: &str, body: Vec<u8>) -> Result<(), StorageError> {
        self.blobs
            .write()
            .await
            .insert((name.to_string(), digest.to_string()), body);
        Ok(())
    }

    async fn start_upload(&self, name: &str) -> Result<String, StorageError> {
        let upload_id = Uuid::new_v4().to_string();
        self.uploads
            .write()
            .await
            .insert((name.to_string(), upload_id.clone()), Vec::new());
        Ok(upload_id)
    }

    async fn append_upload(
        &self,
        name: &str,
        upload_id: &str,
        chunk: &[u8],
    ) -> Result<usize, StorageError> {
        let mut uploads = self.uploads.write().await;
        let buf = uploads
            .get_mut(&(name.to_string(), upload_id.to_string()))
            .ok_or(StorageError::NotFound)?;
        buf.extend_from_slice(chunk);
        Ok(buf.len())
    }

    async fn upload_len(&self, name: &str, upload_id: &str) -> Result<Option<usize>, StorageError> {
        let uploads = self.uploads.read().await;
        Ok(uploads
            .get(&(name.to_string(), upload_id.to_string()))
            .map(|b| b.len()))
    }

    async fn complete_upload(
        &self,
        name: &str,
        upload_id: &str,
        digest: &str,
        final_chunk: &[u8],
    ) -> Result<usize, StorageError> {
        let mut uploads = self.uploads.write().await;
        let mut buf = uploads
            .remove(&(name.to_string(), upload_id.to_string()))
            .ok_or(StorageError::NotFound)?;
        buf.extend_from_slice(final_chunk);

        if sha256_digest(&buf) != digest {
            return Err(StorageError::InvalidDigest);
        }

        let size = buf.len();
        drop(uploads);
        self.put_blob(name, digest, buf).await?;
        Ok(size)
    }
}

pub struct FilesystemStorage {
    root: PathBuf,
}

impl FilesystemStorage {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn manifest_path(&self, name: &str, reference: &str) -> PathBuf {
        self.root.join("manifests").join(key_hash(name, reference))
    }

    fn blob_path(&self, name: &str, digest: &str) -> PathBuf {
        self.root.join("blobs").join(key_hash(name, digest))
    }

    fn upload_path(&self, name: &str, upload_id: &str) -> PathBuf {
        self.root.join("uploads").join(key_hash(name, upload_id))
    }

    fn tags_path(&self, name: &str) -> PathBuf {
        self.root.join("tags").join(key_hash(name, "tags"))
    }
}

#[derive(Debug, Clone)]
pub struct S3StorageConfig {
    pub bucket: String,
    pub region: Option<String>,
    pub endpoint: Option<String>,
    pub access_key_id: Option<String>,
    pub secret_access_key: Option<String>,
    pub root: Option<String>,
}

#[derive(Debug, Clone)]
pub struct GcsStorageConfig {
    pub bucket: String,
    pub endpoint: Option<String>,
    pub credential: Option<String>,
    pub credential_path: Option<String>,
    pub root: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AzblobStorageConfig {
    pub container: String,
    pub endpoint: String,
    pub account_name: Option<String>,
    pub account_key: Option<String>,
    pub root: Option<String>,
}

pub struct S3Storage {
    operator: Operator,
    uploads: RwLock<HashMap<(String, String), Vec<u8>>>,
}

impl S3Storage {
    #[cfg(feature = "s3")]
    pub fn from_config(config: S3StorageConfig) -> Result<Self, StorageError> {
        let mut builder = S3::default().bucket(&config.bucket);
        if let Some(region) = config.region.as_deref() {
            builder = builder.region(region);
        }
        if let Some(endpoint) = config.endpoint.as_deref() {
            builder = builder.endpoint(endpoint);
        }
        if let Some(access_key_id) = config.access_key_id.as_deref() {
            builder = builder.access_key_id(access_key_id);
        }
        if let Some(secret_access_key) = config.secret_access_key.as_deref() {
            builder = builder.secret_access_key(secret_access_key);
        }
        if let Some(root) = config.root.as_deref() {
            builder = builder.root(root);
        }
        let operator =
            Operator::new(builder).map_err(|err| StorageError::Remote(err.to_string()))?;

        Ok(Self {
            operator: operator.finish(),
            uploads: RwLock::new(HashMap::new()),
        })
    }

    #[cfg(not(feature = "s3"))]
    pub fn from_config(_config: S3StorageConfig) -> Result<Self, StorageError> {
        Err(StorageError::Remote(
            "s3 backend is disabled in this build; enable `microvm-storage/s3` feature".to_string(),
        ))
    }

    #[cfg(feature = "gcs")]
    pub fn from_gcs_config(config: GcsStorageConfig) -> Result<Self, StorageError> {
        let mut builder = Gcs::default().bucket(&config.bucket);
        if let Some(endpoint) = config.endpoint.as_deref() {
            builder = builder.endpoint(endpoint);
        }
        if let Some(credential) = config.credential.as_deref() {
            builder = builder.credential(credential);
        }
        if let Some(credential_path) = config.credential_path.as_deref() {
            builder = builder.credential_path(credential_path);
        }
        if let Some(root) = config.root.as_deref() {
            builder = builder.root(root);
        }
        let operator =
            Operator::new(builder).map_err(|err| StorageError::Remote(err.to_string()))?;

        Ok(Self {
            operator: operator.finish(),
            uploads: RwLock::new(HashMap::new()),
        })
    }

    #[cfg(not(feature = "gcs"))]
    pub fn from_gcs_config(_config: GcsStorageConfig) -> Result<Self, StorageError> {
        Err(StorageError::Remote(
            "gcs backend is disabled in this build; enable `microvm-storage/gcs` feature"
                .to_string(),
        ))
    }

    #[cfg(feature = "azblob")]
    pub fn from_azblob_config(config: AzblobStorageConfig) -> Result<Self, StorageError> {
        let mut builder = Azblob::default()
            .container(&config.container)
            .endpoint(&config.endpoint);
        if let Some(account_name) = config.account_name.as_deref() {
            builder = builder.account_name(account_name);
        }
        if let Some(account_key) = config.account_key.as_deref() {
            builder = builder.account_key(account_key);
        }
        if let Some(root) = config.root.as_deref() {
            builder = builder.root(root);
        }
        let operator =
            Operator::new(builder).map_err(|err| StorageError::Remote(err.to_string()))?;

        Ok(Self {
            operator: operator.finish(),
            uploads: RwLock::new(HashMap::new()),
        })
    }

    #[cfg(not(feature = "azblob"))]
    pub fn from_azblob_config(_config: AzblobStorageConfig) -> Result<Self, StorageError> {
        Err(StorageError::Remote(
            "azblob backend is disabled in this build; enable `microvm-storage/azblob` feature"
                .to_string(),
        ))
    }

    #[cfg(test)]
    fn from_operator(operator: Operator) -> Self {
        Self {
            operator,
            uploads: RwLock::new(HashMap::new()),
        }
    }

    fn manifest_key(name: &str, reference: &str) -> String {
        format!("manifests/{}", key_hash(name, reference))
    }

    fn blob_key(name: &str, digest: &str) -> String {
        format!("blobs/{}", key_hash(name, digest))
    }

    fn tags_key(name: &str) -> String {
        format!("tags/{}", key_hash(name, "tags"))
    }
}

fn map_opendal_error(err: opendal::Error) -> StorageError {
    if err.kind() == ErrorKind::NotFound {
        StorageError::NotFound
    } else {
        StorageError::Remote(err.to_string())
    }
}

#[async_trait]
impl RegistryStorage for FilesystemStorage {
    async fn get_manifest(
        &self,
        name: &str,
        reference: &str,
    ) -> Result<Option<ManifestRecord>, StorageError> {
        let path = self.manifest_path(name, reference);
        if !path.exists() {
            return Ok(None);
        }

        let bytes = fs::read(path)
            .await
            .map_err(|err| StorageError::Io(err.to_string()))?;

        let Some(first_nl) = bytes.iter().position(|b| *b == b'\n') else {
            return Err(StorageError::Io(
                "manifest metadata missing digest".to_string(),
            ));
        };
        let Some(second_nl_rel) = bytes[first_nl + 1..].iter().position(|b| *b == b'\n') else {
            return Err(StorageError::Io(
                "manifest metadata missing media type".to_string(),
            ));
        };
        let second_nl = first_nl + 1 + second_nl_rel;

        let digest = String::from_utf8(bytes[..first_nl].to_vec())
            .map_err(|err| StorageError::Io(err.to_string()))?;
        let media_type = String::from_utf8(bytes[first_nl + 1..second_nl].to_vec())
            .map_err(|err| StorageError::Io(err.to_string()))?;
        let body = bytes[second_nl + 1..].to_vec();

        Ok(Some(ManifestRecord {
            digest,
            media_type,
            body,
        }))
    }

    async fn put_manifest(
        &self,
        name: &str,
        reference: &str,
        digest: &str,
        media_type: &str,
        body: Vec<u8>,
    ) -> Result<(), StorageError> {
        let path = self.manifest_path(name, reference);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .await
                .map_err(|err| StorageError::Io(err.to_string()))?;
        }

        let mut payload = Vec::new();
        payload.extend_from_slice(digest.as_bytes());
        payload.push(b'\n');
        payload.extend_from_slice(media_type.as_bytes());
        payload.push(b'\n');
        payload.extend_from_slice(&body);
        fs::write(path, payload)
            .await
            .map_err(|err| StorageError::Io(err.to_string()))?;

        let tags_path = self.tags_path(name);
        if let Some(parent) = tags_path.parent() {
            fs::create_dir_all(parent)
                .await
                .map_err(|err| StorageError::Io(err.to_string()))?;
        }
        let mut tags = self.list_tags(name).await?;
        if !tags.iter().any(|tag| tag == reference) {
            tags.push(reference.to_string());
            tags.sort();
            let mut encoded = tags.join("\n");
            encoded.push('\n');
            fs::write(tags_path, encoded)
                .await
                .map_err(|err| StorageError::Io(err.to_string()))?;
        }
        Ok(())
    }

    async fn list_tags(&self, name: &str) -> Result<Vec<String>, StorageError> {
        let path = self.tags_path(name);
        if !path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(path)
            .await
            .map_err(|err| StorageError::Io(err.to_string()))?;
        let tags = raw
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(ToOwned::to_owned)
            .collect::<Vec<_>>();
        Ok(tags)
    }

    async fn get_blob(&self, name: &str, digest: &str) -> Result<Option<Vec<u8>>, StorageError> {
        let path = self.blob_path(name, digest);
        if !path.exists() {
            return Ok(None);
        }
        fs::read(path)
            .await
            .map(Some)
            .map_err(|err| StorageError::Io(err.to_string()))
    }

    async fn put_blob(&self, name: &str, digest: &str, body: Vec<u8>) -> Result<(), StorageError> {
        let path = self.blob_path(name, digest);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .await
                .map_err(|err| StorageError::Io(err.to_string()))?;
        }
        fs::write(path, body)
            .await
            .map_err(|err| StorageError::Io(err.to_string()))
    }

    async fn start_upload(&self, name: &str) -> Result<String, StorageError> {
        let upload_id = Uuid::new_v4().to_string();
        let path = self.upload_path(name, &upload_id);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .await
                .map_err(|err| StorageError::Io(err.to_string()))?;
        }
        fs::write(path, [])
            .await
            .map_err(|err| StorageError::Io(err.to_string()))?;
        Ok(upload_id)
    }

    async fn append_upload(
        &self,
        name: &str,
        upload_id: &str,
        chunk: &[u8],
    ) -> Result<usize, StorageError> {
        let path = self.upload_path(name, upload_id);
        if !path.exists() {
            return Err(StorageError::NotFound);
        }
        let mut file = fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .await
            .map_err(|err| StorageError::Io(err.to_string()))?;
        file.write_all(chunk)
            .await
            .map_err(|err| StorageError::Io(err.to_string()))?;
        file.flush()
            .await
            .map_err(|err| StorageError::Io(err.to_string()))?;
        let metadata = fs::metadata(path)
            .await
            .map_err(|err| StorageError::Io(err.to_string()))?;
        Ok(metadata.len() as usize)
    }

    async fn upload_len(&self, name: &str, upload_id: &str) -> Result<Option<usize>, StorageError> {
        let path = self.upload_path(name, upload_id);
        if !path.exists() {
            return Ok(None);
        }
        let metadata = fs::metadata(path)
            .await
            .map_err(|err| StorageError::Io(err.to_string()))?;
        Ok(Some(metadata.len() as usize))
    }

    async fn complete_upload(
        &self,
        name: &str,
        upload_id: &str,
        digest: &str,
        final_chunk: &[u8],
    ) -> Result<usize, StorageError> {
        let path = self.upload_path(name, upload_id);
        if !path.exists() {
            return Err(StorageError::NotFound);
        }

        let mut buf = fs::read(&path)
            .await
            .map_err(|err| StorageError::Io(err.to_string()))?;
        buf.extend_from_slice(final_chunk);
        if sha256_digest(&buf) != digest {
            return Err(StorageError::InvalidDigest);
        }
        let size = buf.len();

        self.put_blob(name, digest, buf).await?;
        fs::remove_file(path)
            .await
            .map_err(|err| StorageError::Io(err.to_string()))?;
        Ok(size)
    }
}

#[async_trait]
impl RegistryStorage for S3Storage {
    async fn get_manifest(
        &self,
        name: &str,
        reference: &str,
    ) -> Result<Option<ManifestRecord>, StorageError> {
        let key = Self::manifest_key(name, reference);
        let bytes = match self.operator.read(&key).await {
            Ok(bytes) => bytes,
            Err(err) => {
                if err.kind() == ErrorKind::NotFound {
                    return Ok(None);
                }
                return Err(map_opendal_error(err));
            }
        };

        let payload = bytes.to_vec();
        let Some(first_nl) = payload.iter().position(|b| *b == b'\n') else {
            return Err(StorageError::Remote(
                "manifest metadata missing digest".to_string(),
            ));
        };
        let Some(second_nl_rel) = payload[first_nl + 1..].iter().position(|b| *b == b'\n') else {
            return Err(StorageError::Remote(
                "manifest metadata missing media type".to_string(),
            ));
        };
        let second_nl = first_nl + 1 + second_nl_rel;

        let digest = String::from_utf8(payload[..first_nl].to_vec())
            .map_err(|err| StorageError::Remote(err.to_string()))?;
        let media_type = String::from_utf8(payload[first_nl + 1..second_nl].to_vec())
            .map_err(|err| StorageError::Remote(err.to_string()))?;
        let body = payload[second_nl + 1..].to_vec();

        Ok(Some(ManifestRecord {
            digest,
            media_type,
            body,
        }))
    }

    async fn put_manifest(
        &self,
        name: &str,
        reference: &str,
        digest: &str,
        media_type: &str,
        body: Vec<u8>,
    ) -> Result<(), StorageError> {
        let key = Self::manifest_key(name, reference);
        let mut payload = Vec::new();
        payload.extend_from_slice(digest.as_bytes());
        payload.push(b'\n');
        payload.extend_from_slice(media_type.as_bytes());
        payload.push(b'\n');
        payload.extend_from_slice(&body);
        self.operator
            .write(&key, payload)
            .await
            .map_err(map_opendal_error)?;

        let tags_key = Self::tags_key(name);
        let mut tags = self.list_tags(name).await?;
        if !tags.iter().any(|tag| tag == reference) {
            tags.push(reference.to_string());
            tags.sort();
            let mut encoded = tags.join("\n");
            encoded.push('\n');
            self.operator
                .write(&tags_key, encoded.into_bytes())
                .await
                .map_err(map_opendal_error)?;
        }
        Ok(())
    }

    async fn list_tags(&self, name: &str) -> Result<Vec<String>, StorageError> {
        let tags_key = Self::tags_key(name);
        let raw = match self.operator.read(&tags_key).await {
            Ok(bytes) => bytes,
            Err(err) => {
                if err.kind() == ErrorKind::NotFound {
                    return Ok(Vec::new());
                }
                return Err(map_opendal_error(err));
            }
        };
        let tags = String::from_utf8(raw.to_vec())
            .map_err(|err| StorageError::Remote(err.to_string()))?
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(ToOwned::to_owned)
            .collect::<Vec<_>>();
        Ok(tags)
    }

    async fn get_blob(&self, name: &str, digest: &str) -> Result<Option<Vec<u8>>, StorageError> {
        let key = Self::blob_key(name, digest);
        match self.operator.read(&key).await {
            Ok(bytes) => Ok(Some(bytes.to_vec())),
            Err(err) => {
                if err.kind() == ErrorKind::NotFound {
                    Ok(None)
                } else {
                    Err(map_opendal_error(err))
                }
            }
        }
    }

    async fn put_blob(&self, name: &str, digest: &str, body: Vec<u8>) -> Result<(), StorageError> {
        let key = Self::blob_key(name, digest);
        self.operator
            .write(&key, body)
            .await
            .map_err(map_opendal_error)?;
        Ok(())
    }

    async fn start_upload(&self, name: &str) -> Result<String, StorageError> {
        let upload_id = Uuid::new_v4().to_string();
        self.uploads
            .write()
            .await
            .insert((name.to_string(), upload_id.clone()), Vec::new());
        Ok(upload_id)
    }

    async fn append_upload(
        &self,
        name: &str,
        upload_id: &str,
        chunk: &[u8],
    ) -> Result<usize, StorageError> {
        let mut uploads = self.uploads.write().await;
        let buf = uploads
            .get_mut(&(name.to_string(), upload_id.to_string()))
            .ok_or(StorageError::NotFound)?;
        buf.extend_from_slice(chunk);
        Ok(buf.len())
    }

    async fn upload_len(&self, name: &str, upload_id: &str) -> Result<Option<usize>, StorageError> {
        let uploads = self.uploads.read().await;
        Ok(uploads
            .get(&(name.to_string(), upload_id.to_string()))
            .map(|b| b.len()))
    }

    async fn complete_upload(
        &self,
        name: &str,
        upload_id: &str,
        digest: &str,
        final_chunk: &[u8],
    ) -> Result<usize, StorageError> {
        let mut uploads = self.uploads.write().await;
        let mut buf = uploads
            .remove(&(name.to_string(), upload_id.to_string()))
            .ok_or(StorageError::NotFound)?;
        buf.extend_from_slice(final_chunk);

        if sha256_digest(&buf) != digest {
            return Err(StorageError::InvalidDigest);
        }

        let size = buf.len();
        drop(uploads);
        self.put_blob(name, digest, buf).await?;
        Ok(size)
    }
}

pub fn sha256_digest(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    format!("sha256:{:x}", digest)
}

fn key_hash(a: &str, b: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(a.as_bytes());
    hasher.update([0]);
    hasher.update(b.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// Parse a human-readable byte size string (e.g., "500MB", "2GB", "1073741824").
/// Supports B, KB, MB, GB, TB suffixes (case-insensitive). Plain numbers are bytes.
pub fn parse_byte_size(input: &str) -> Option<usize> {
    let input = input.trim();
    let (num_part, multiplier) =
        if let Some(num) = input.strip_suffix("TB").or(input.strip_suffix("tb")) {
            (num.trim(), 1_000_000_000_000usize)
        } else if let Some(num) = input.strip_suffix("GB").or(input.strip_suffix("gb")) {
            (num.trim(), 1_000_000_000)
        } else if let Some(num) = input.strip_suffix("MB").or(input.strip_suffix("mb")) {
            (num.trim(), 1_000_000)
        } else if let Some(num) = input.strip_suffix("KB").or(input.strip_suffix("kb")) {
            (num.trim(), 1_000)
        } else if let Some(num) = input.strip_suffix("B").or(input.strip_suffix("b")) {
            (num.trim(), 1)
        } else {
            (input, 1)
        };
    let n: usize = num_part.parse().ok()?;
    n.checked_mul(multiplier)
}

/// Wraps any [`RegistryStorage`] and enforces a maximum total bytes stored.
///
/// Tracks cumulative bytes written via `put_blob`, `put_manifest`, and
/// `complete_upload`. Rejects writes that would exceed `max_bytes` with
/// [`StorageError::QuotaExceeded`].
pub struct QuotaStorage {
    inner: Arc<dyn RegistryStorage>,
    used: AtomicUsize,
    max_bytes: usize,
}

impl QuotaStorage {
    pub fn new(inner: Arc<dyn RegistryStorage>, max_bytes: usize) -> Self {
        Self {
            inner,
            used: AtomicUsize::new(0),
            max_bytes,
        }
    }

    pub fn used_bytes(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }

    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    fn try_reserve(&self, additional: usize) -> Result<(), StorageError> {
        let mut current = self.used.load(Ordering::Relaxed);
        loop {
            let new_total = current.saturating_add(additional);
            if new_total > self.max_bytes {
                return Err(StorageError::QuotaExceeded {
                    limit: self.max_bytes,
                    current,
                });
            }
            match self.used.compare_exchange_weak(
                current,
                new_total,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Ok(()),
                Err(actual) => current = actual,
            }
        }
    }
}

#[async_trait]
impl RegistryStorage for QuotaStorage {
    async fn get_manifest(
        &self,
        name: &str,
        reference: &str,
    ) -> Result<Option<ManifestRecord>, StorageError> {
        self.inner.get_manifest(name, reference).await
    }

    async fn put_manifest(
        &self,
        name: &str,
        reference: &str,
        digest: &str,
        media_type: &str,
        body: Vec<u8>,
    ) -> Result<(), StorageError> {
        self.try_reserve(body.len())?;
        self.inner
            .put_manifest(name, reference, digest, media_type, body)
            .await
    }

    async fn list_tags(&self, name: &str) -> Result<Vec<String>, StorageError> {
        self.inner.list_tags(name).await
    }

    async fn get_blob(&self, name: &str, digest: &str) -> Result<Option<Vec<u8>>, StorageError> {
        self.inner.get_blob(name, digest).await
    }

    async fn put_blob(&self, name: &str, digest: &str, body: Vec<u8>) -> Result<(), StorageError> {
        self.try_reserve(body.len())?;
        self.inner.put_blob(name, digest, body).await
    }

    async fn start_upload(&self, name: &str) -> Result<String, StorageError> {
        self.inner.start_upload(name).await
    }

    async fn append_upload(
        &self,
        name: &str,
        upload_id: &str,
        chunk: &[u8],
    ) -> Result<usize, StorageError> {
        self.inner.append_upload(name, upload_id, chunk).await
    }

    async fn upload_len(&self, name: &str, upload_id: &str) -> Result<Option<usize>, StorageError> {
        self.inner.upload_len(name, upload_id).await
    }

    async fn complete_upload(
        &self,
        name: &str,
        upload_id: &str,
        digest: &str,
        final_chunk: &[u8],
    ) -> Result<usize, StorageError> {
        let pending =
            self.inner.upload_len(name, upload_id).await?.unwrap_or(0) + final_chunk.len();
        self.try_reserve(pending)?;
        self.inner
            .complete_upload(name, upload_id, digest, final_chunk)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opendal::services::Memory;

    #[tokio::test]
    async fn in_memory_upload_commit_and_get_blob() {
        let storage = InMemoryStorage::new();
        let name = "library/alpine";
        let upload_id = storage.start_upload(name).await.unwrap();
        storage
            .append_upload(name, &upload_id, b"hello")
            .await
            .unwrap();

        let digest = sha256_digest(b"hello world");
        let size = storage
            .complete_upload(name, &upload_id, &digest, b" world")
            .await
            .unwrap();

        assert_eq!(size, 11);
        let blob = storage.get_blob(name, &digest).await.unwrap().unwrap();
        assert_eq!(blob, b"hello world");
    }

    #[tokio::test]
    async fn in_memory_rejects_invalid_digest() {
        let storage = InMemoryStorage::new();
        let name = "org/app";
        let upload_id = storage.start_upload(name).await.unwrap();
        storage
            .append_upload(name, &upload_id, b"abc")
            .await
            .unwrap();

        let err = storage
            .complete_upload(name, &upload_id, "sha256:deadbeef", b"")
            .await
            .unwrap_err();
        assert_eq!(err, StorageError::InvalidDigest);
    }

    #[tokio::test]
    async fn filesystem_roundtrip_blob_and_manifest() {
        let temp = std::env::temp_dir().join(format!("microvm-storage-test-{}", Uuid::new_v4()));
        let storage = FilesystemStorage::new(&temp);

        let blob_digest = sha256_digest(b"data");
        storage
            .put_blob("org/app", &blob_digest, b"data".to_vec())
            .await
            .unwrap();
        let blob = storage
            .get_blob("org/app", &blob_digest)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(blob, b"data");

        storage
            .put_manifest(
                "org/app",
                "latest",
                "sha256:manifest",
                "application/vnd.oci.image.manifest.v1+json",
                b"{\"schemaVersion\":2}".to_vec(),
            )
            .await
            .unwrap();
        let manifest = storage
            .get_manifest("org/app", "latest")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(manifest.digest, "sha256:manifest");

        let tags = storage.list_tags("org/app").await.unwrap();
        assert_eq!(tags, vec!["latest".to_string()]);

        let _ = fs::remove_dir_all(&temp).await;
    }

    #[tokio::test]
    async fn s3_storage_roundtrip_with_memory_operator() {
        let operator = Operator::new(Memory::default()).unwrap().finish();
        let storage = S3Storage::from_operator(operator);

        let blob_digest = sha256_digest(b"object-store");
        storage
            .put_blob("org/app", &blob_digest, b"object-store".to_vec())
            .await
            .unwrap();
        let blob = storage
            .get_blob("org/app", &blob_digest)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(blob, b"object-store");

        storage
            .put_manifest(
                "org/app",
                "stable",
                "sha256:manifest-1",
                "application/vnd.oci.image.manifest.v1+json",
                b"{\"schemaVersion\":2}".to_vec(),
            )
            .await
            .unwrap();
        let manifest = storage
            .get_manifest("org/app", "stable")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(manifest.digest, "sha256:manifest-1");

        let tags = storage.list_tags("org/app").await.unwrap();
        assert_eq!(tags, vec!["stable".to_string()]);
    }

    #[test]
    fn parse_byte_size_handles_units() {
        assert_eq!(parse_byte_size("100"), Some(100));
        assert_eq!(parse_byte_size("500MB"), Some(500_000_000));
        assert_eq!(parse_byte_size("2GB"), Some(2_000_000_000));
        assert_eq!(parse_byte_size("1KB"), Some(1_000));
        assert_eq!(parse_byte_size("1TB"), Some(1_000_000_000_000));
        assert_eq!(parse_byte_size("10B"), Some(10));
        assert_eq!(parse_byte_size("500mb"), Some(500_000_000));
        assert_eq!(parse_byte_size("abc"), None);
    }

    #[tokio::test]
    async fn quota_storage_rejects_when_exceeded() {
        let inner = Arc::new(InMemoryStorage::new());
        let storage = QuotaStorage::new(inner, 50);

        let digest = sha256_digest(b"small");
        storage
            .put_blob("org/app", &digest, b"small".to_vec())
            .await
            .unwrap();
        assert_eq!(storage.used_bytes(), 5);

        let big = vec![0u8; 100];
        let big_digest = sha256_digest(&big);
        let err = storage
            .put_blob("org/app", &big_digest, big)
            .await
            .unwrap_err();
        assert!(matches!(err, StorageError::QuotaExceeded { .. }));
    }

    #[tokio::test]
    async fn quota_storage_allows_within_limit() {
        let inner = Arc::new(InMemoryStorage::new());
        let storage = QuotaStorage::new(inner, 1000);

        let data = b"hello world";
        let digest = sha256_digest(data);
        storage
            .put_blob("org/app", &digest, data.to_vec())
            .await
            .unwrap();

        let blob = storage.get_blob("org/app", &digest).await.unwrap().unwrap();
        assert_eq!(blob, data);
        assert_eq!(storage.used_bytes(), 11);
    }
}
