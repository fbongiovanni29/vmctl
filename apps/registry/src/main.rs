use std::{net::SocketAddr, sync::Arc};

use anyhow::{Context, Result};
use microvm_registry::{build_app_with_state, AuthConfig, RegistryPolicyConfig, RegistryState};
use microvm_storage::{
    parse_byte_size, AzblobStorageConfig, FilesystemStorage, GcsStorageConfig, InMemoryStorage,
    QuotaStorage, RegistryStorage, S3Storage, S3StorageConfig,
};
use serde::Deserialize;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("microvm_registry=info,tower_http=info"));
    tracing_subscriber::fmt().with_env_filter(env_filter).init();

    let storage = choose_storage().await?;
    let auth = std::env::var("MICROVM_REGISTRY_WRITE_TOKEN")
        .ok()
        .filter(|token| !token.trim().is_empty())
        .map(AuthConfig::write_bearer)
        .unwrap_or_else(AuthConfig::none);
    let read_token = std::env::var("MICROVM_REGISTRY_READ_TOKEN")
        .ok()
        .filter(|token| !token.trim().is_empty());
    let jwt_secret = std::env::var("MICROVM_REGISTRY_JWT_HS256_SECRET")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let jwt_issuer = std::env::var("MICROVM_REGISTRY_JWT_ISSUER")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let jwt_audience = std::env::var("MICROVM_REGISTRY_JWT_AUDIENCE")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let auth = load_authz_from_env(auth.with_read_bearer(read_token).with_jwt_hs256(
        jwt_secret,
        jwt_issuer,
        jwt_audience,
    ))
    .await?;
    let policy = load_policy_from_env().await?;
    let audit_log = std::env::var("MICROVM_REGISTRY_AUDIT_LOG")
        .ok()
        .filter(|path| !path.trim().is_empty())
        .map(std::path::PathBuf::from);
    let discovery_peers = split_csv_env("MICROVM_REGISTRY_DISCOVERY_PEERS");
    let mirror_targets = split_csv_env("MICROVM_REGISTRY_MIRROR_TARGETS");
    let mirror_bearer_token = std::env::var("MICROVM_REGISTRY_MIRROR_AUTH_TOKEN")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let app = build_app_with_state(
        RegistryState::with_storage_auth_and_policy(storage, auth, policy)
            .with_audit_log_path(audit_log)
            .with_discovery_peers(discovery_peers)
            .with_mirror_targets(mirror_targets, mirror_bearer_token),
    );

    let addr = std::env::var("MICROVM_REGISTRY_ADDR")
        .ok()
        .and_then(|raw| raw.parse::<SocketAddr>().ok())
        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 8080)));
    tracing::info!("listening on {addr}");

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

fn split_csv_env(key: &str) -> Vec<String> {
    std::env::var(key)
        .ok()
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

#[derive(Debug, Deserialize)]
struct RegistryAuthFile {
    #[serde(default)]
    tokens: Vec<ScopedToken>,
}

#[derive(Debug, Deserialize)]
struct ScopedToken {
    token: String,
    #[serde(default)]
    write_prefixes: Vec<String>,
    #[serde(default)]
    read_prefixes: Vec<String>,
}

async fn choose_storage() -> Result<Arc<dyn RegistryStorage>> {
    let mode = std::env::var("MICROVM_STORAGE_MODE").unwrap_or_else(|_| "auto".to_string());
    let data_dir = std::env::var("MICROVM_REGISTRY_DATA_DIR")
        .unwrap_or_else(|_| ".microvm-registry-data".to_string());
    let s3_config = load_s3_config();
    let gcs_config = load_gcs_config();
    let azblob_config = load_azblob_config();

    let storage: Arc<dyn RegistryStorage> = match mode.as_str() {
        "memory" => {
            tracing::info!("storage backend=memory");
            Arc::new(InMemoryStorage::new())
        }
        "fs" => {
            tracing::info!("storage backend=filesystem path={data_dir}");
            Arc::new(FilesystemStorage::new(data_dir))
        }
        "s3" => {
            let config = s3_config.context("missing required S3 config; set MICROVM_S3_BUCKET")?;
            tracing::info!(
                "storage backend=s3 bucket={} endpoint={:?} root={:?}",
                config.bucket,
                config.endpoint,
                config.root
            );
            Arc::new(S3Storage::from_config(config)?)
        }
        "gcs" => {
            let config =
                gcs_config.context("missing required GCS config; set MICROVM_GCS_BUCKET")?;
            tracing::info!(
                "storage backend=gcs bucket={} endpoint={:?} root={:?}",
                config.bucket,
                config.endpoint,
                config.root
            );
            Arc::new(S3Storage::from_gcs_config(config)?)
        }
        "azblob" => {
            let config = azblob_config.context(
                "missing required AZBlob config; set MICROVM_AZBLOB_CONTAINER and MICROVM_AZBLOB_ENDPOINT",
            )?;
            tracing::info!(
                "storage backend=azblob container={} endpoint={} root={:?}",
                config.container,
                config.endpoint,
                config.root
            );
            Arc::new(S3Storage::from_azblob_config(config)?)
        }
        _ => {
            if let Some(config) = s3_config {
                tracing::info!(
                    "storage backend=s3 (auto) bucket={} endpoint={:?} root={:?}",
                    config.bucket,
                    config.endpoint,
                    config.root
                );
                Arc::new(S3Storage::from_config(config)?)
            } else if let Some(config) = gcs_config {
                tracing::info!(
                    "storage backend=gcs (auto) bucket={} endpoint={:?} root={:?}",
                    config.bucket,
                    config.endpoint,
                    config.root
                );
                Arc::new(S3Storage::from_gcs_config(config)?)
            } else if let Some(config) = azblob_config {
                tracing::info!(
                    "storage backend=azblob (auto) container={} endpoint={} root={:?}",
                    config.container,
                    config.endpoint,
                    config.root
                );
                Arc::new(S3Storage::from_azblob_config(config)?)
            } else {
                tracing::info!("storage backend=filesystem (auto fallback) path={data_dir}");
                Arc::new(FilesystemStorage::new(data_dir))
            }
        }
    };

    if let Some(quota) = storage_quota() {
        tracing::info!("storage quota={} bytes", quota);
        Ok(Arc::new(QuotaStorage::new(storage, quota)))
    } else {
        Ok(storage)
    }
}

fn storage_quota() -> Option<usize> {
    let raw = std::env::var("MICROVM_REGISTRY_STORAGE_QUOTA")
        .ok()
        .filter(|v| !v.trim().is_empty())?;
    let size = parse_byte_size(&raw)?;
    if size == 0 {
        return None;
    }
    Some(size)
}

fn load_s3_config() -> Option<S3StorageConfig> {
    let bucket = std::env::var("MICROVM_S3_BUCKET")
        .ok()
        .filter(|value| !value.trim().is_empty())?;
    let region = std::env::var("MICROVM_S3_REGION")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let endpoint = std::env::var("MICROVM_S3_ENDPOINT")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let access_key_id = std::env::var("MICROVM_S3_ACCESS_KEY_ID")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let secret_access_key = std::env::var("MICROVM_S3_SECRET_ACCESS_KEY")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let root = std::env::var("MICROVM_S3_PREFIX")
        .ok()
        .filter(|value| !value.trim().is_empty());

    Some(S3StorageConfig {
        bucket,
        region,
        endpoint,
        access_key_id,
        secret_access_key,
        root,
    })
}

fn load_gcs_config() -> Option<GcsStorageConfig> {
    let bucket = std::env::var("MICROVM_GCS_BUCKET")
        .ok()
        .filter(|value| !value.trim().is_empty())?;
    let endpoint = std::env::var("MICROVM_GCS_ENDPOINT")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let credential = std::env::var("MICROVM_GCS_CREDENTIAL")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let credential_path = std::env::var("MICROVM_GCS_CREDENTIAL_PATH")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let root = std::env::var("MICROVM_GCS_PREFIX")
        .ok()
        .filter(|value| !value.trim().is_empty());

    Some(GcsStorageConfig {
        bucket,
        endpoint,
        credential,
        credential_path,
        root,
    })
}

fn load_azblob_config() -> Option<AzblobStorageConfig> {
    let container = std::env::var("MICROVM_AZBLOB_CONTAINER")
        .ok()
        .filter(|value| !value.trim().is_empty())?;
    let endpoint = std::env::var("MICROVM_AZBLOB_ENDPOINT")
        .ok()
        .filter(|value| !value.trim().is_empty())?;
    let account_name = std::env::var("MICROVM_AZBLOB_ACCOUNT_NAME")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let account_key = std::env::var("MICROVM_AZBLOB_ACCOUNT_KEY")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let root = std::env::var("MICROVM_AZBLOB_PREFIX")
        .ok()
        .filter(|value| !value.trim().is_empty());

    Some(AzblobStorageConfig {
        container,
        endpoint,
        account_name,
        account_key,
        root,
    })
}

async fn load_policy_from_env() -> Result<RegistryPolicyConfig> {
    let Some(path) = std::env::var("MICROVM_REGISTRY_POLICY_FILE").ok() else {
        return Ok(RegistryPolicyConfig::default());
    };
    let raw = tokio::fs::read_to_string(&path)
        .await
        .with_context(|| format!("failed to read registry policy file {path}"))?;
    let policy = toml::from_str::<RegistryPolicyConfig>(&raw)
        .with_context(|| format!("failed to parse registry policy file {path}"))?;
    tracing::info!("loaded registry policy file {path}");
    Ok(policy)
}

async fn load_authz_from_env(auth: AuthConfig) -> Result<AuthConfig> {
    let Some(path) = std::env::var("MICROVM_REGISTRY_AUTH_FILE").ok() else {
        return Ok(auth);
    };
    let raw = tokio::fs::read_to_string(&path)
        .await
        .with_context(|| format!("failed to read registry auth file {path}"))?;
    let parsed = toml::from_str::<RegistryAuthFile>(&raw)
        .with_context(|| format!("failed to parse registry auth file {path}"))?;
    let mut scoped = std::collections::HashMap::new();
    let mut scoped_read = std::collections::HashMap::new();
    for token in parsed.tokens {
        scoped.insert(token.token.clone(), token.write_prefixes);
        scoped_read.insert(token.token, token.read_prefixes);
    }
    tracing::info!("loaded registry auth file {path}");
    Ok(auth
        .with_scoped_tokens(scoped)
        .with_scoped_read_tokens(scoped_read))
}

#[cfg(test)]
mod tests {
    use super::*;
    use microvm_storage::sha256_digest;
    use std::sync::{Mutex, OnceLock};
    use tempfile::tempdir;

    fn env_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    fn clear_registry_env() {
        let keys = [
            "MICROVM_STORAGE_MODE",
            "MICROVM_REGISTRY_DATA_DIR",
            "MICROVM_S3_BUCKET",
            "MICROVM_S3_REGION",
            "MICROVM_S3_ENDPOINT",
            "MICROVM_S3_ACCESS_KEY_ID",
            "MICROVM_S3_SECRET_ACCESS_KEY",
            "MICROVM_S3_PREFIX",
            "MICROVM_GCS_BUCKET",
            "MICROVM_GCS_ENDPOINT",
            "MICROVM_GCS_CREDENTIAL",
            "MICROVM_GCS_CREDENTIAL_PATH",
            "MICROVM_GCS_PREFIX",
            "MICROVM_AZBLOB_CONTAINER",
            "MICROVM_AZBLOB_ENDPOINT",
            "MICROVM_AZBLOB_ACCOUNT_NAME",
            "MICROVM_AZBLOB_ACCOUNT_KEY",
            "MICROVM_AZBLOB_PREFIX",
            "MICROVM_REGISTRY_POLICY_FILE",
            "MICROVM_REGISTRY_AUTH_FILE",
            "MICROVM_REGISTRY_DISCOVERY_PEERS",
        ];
        for key in keys {
            std::env::remove_var(key);
        }
    }

    #[test]
    fn split_csv_env_trims_and_ignores_empty_values() {
        let _guard = env_lock().lock().unwrap();
        clear_registry_env();
        std::env::set_var("MICROVM_REGISTRY_DISCOVERY_PEERS", "a,b, c ,,");
        let peers = split_csv_env("MICROVM_REGISTRY_DISCOVERY_PEERS");
        assert_eq!(peers, vec!["a", "b", "c"]);
        clear_registry_env();
    }

    #[test]
    fn load_s3_config_reads_optional_fields() {
        let _guard = env_lock().lock().unwrap();
        clear_registry_env();
        std::env::set_var("MICROVM_S3_BUCKET", "bucket-a");
        std::env::set_var("MICROVM_S3_REGION", "us-east-1");
        std::env::set_var("MICROVM_S3_ENDPOINT", "https://s3.example.com");
        std::env::set_var("MICROVM_S3_ACCESS_KEY_ID", "key");
        std::env::set_var("MICROVM_S3_SECRET_ACCESS_KEY", "secret");
        std::env::set_var("MICROVM_S3_PREFIX", "root");

        let config = load_s3_config().unwrap();
        assert_eq!(config.bucket, "bucket-a");
        assert_eq!(config.region.as_deref(), Some("us-east-1"));
        assert_eq!(config.endpoint.as_deref(), Some("https://s3.example.com"));
        assert_eq!(config.access_key_id.as_deref(), Some("key"));
        assert_eq!(config.secret_access_key.as_deref(), Some("secret"));
        assert_eq!(config.root.as_deref(), Some("root"));
        clear_registry_env();
    }

    #[test]
    fn load_gcs_config_reads_optional_fields() {
        let _guard = env_lock().lock().unwrap();
        clear_registry_env();
        std::env::set_var("MICROVM_GCS_BUCKET", "bucket-b");
        std::env::set_var("MICROVM_GCS_ENDPOINT", "https://storage.googleapis.com");
        std::env::set_var("MICROVM_GCS_CREDENTIAL", "{\"type\":\"service_account\"}");
        std::env::set_var("MICROVM_GCS_CREDENTIAL_PATH", "/tmp/cred.json");
        std::env::set_var("MICROVM_GCS_PREFIX", "images");

        let config = load_gcs_config().unwrap();
        assert_eq!(config.bucket, "bucket-b");
        assert_eq!(
            config.endpoint.as_deref(),
            Some("https://storage.googleapis.com")
        );
        assert_eq!(
            config.credential.as_deref(),
            Some("{\"type\":\"service_account\"}")
        );
        assert_eq!(config.credential_path.as_deref(), Some("/tmp/cred.json"));
        assert_eq!(config.root.as_deref(), Some("images"));
        clear_registry_env();
    }

    #[test]
    fn load_azblob_config_reads_optional_fields() {
        let _guard = env_lock().lock().unwrap();
        clear_registry_env();
        std::env::set_var("MICROVM_AZBLOB_CONTAINER", "container-a");
        std::env::set_var(
            "MICROVM_AZBLOB_ENDPOINT",
            "https://account.blob.core.windows.net",
        );
        std::env::set_var("MICROVM_AZBLOB_ACCOUNT_NAME", "account");
        std::env::set_var("MICROVM_AZBLOB_ACCOUNT_KEY", "key");
        std::env::set_var("MICROVM_AZBLOB_PREFIX", "registry");

        let config = load_azblob_config().unwrap();
        assert_eq!(config.container, "container-a");
        assert_eq!(
            config.endpoint,
            "https://account.blob.core.windows.net".to_string()
        );
        assert_eq!(config.account_name.as_deref(), Some("account"));
        assert_eq!(config.account_key.as_deref(), Some("key"));
        assert_eq!(config.root.as_deref(), Some("registry"));
        clear_registry_env();
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn load_policy_from_env_reads_toml_file() {
        let _guard = env_lock().lock().unwrap();
        clear_registry_env();
        let dir = tempdir().unwrap();
        let path = dir.path().join("policy.toml");
        tokio::fs::write(
            &path,
            "default_require_signature = true\n[[repositories]]\nname = \"team/*\"\nrequire_signature = false\n"
                .as_bytes(),
        )
        .await
        .unwrap();
        std::env::set_var("MICROVM_REGISTRY_POLICY_FILE", &path);

        let policy = load_policy_from_env().await.unwrap();
        assert!(policy.default_require_signature);
        assert_eq!(policy.repositories.len(), 1);
        assert_eq!(policy.repositories[0].name, "team/*");
        assert!(!policy.repositories[0].require_signature);
        clear_registry_env();
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn load_authz_from_env_reads_scoped_tokens() {
        let _guard = env_lock().lock().unwrap();
        clear_registry_env();
        let dir = tempdir().unwrap();
        let path = dir.path().join("auth.toml");
        tokio::fs::write(
            &path,
            "[[tokens]]\ntoken = \"writer\"\nwrite_prefixes = [\"team/\"]\nread_prefixes = [\"team/\", \"public/\"]\n"
                .as_bytes(),
        )
        .await
        .unwrap();
        std::env::set_var("MICROVM_REGISTRY_AUTH_FILE", &path);

        let auth = load_authz_from_env(AuthConfig::none()).await.unwrap();
        let rendered = format!("{auth:?}");
        assert!(rendered.contains("writer"));
        assert!(rendered.contains("team/"));
        assert!(rendered.contains("public/"));
        clear_registry_env();
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn choose_storage_supports_memory_mode() {
        let _guard = env_lock().lock().unwrap();
        clear_registry_env();
        std::env::set_var("MICROVM_STORAGE_MODE", "memory");

        let storage = choose_storage().await.unwrap();
        let upload = storage.start_upload("org/app").await.unwrap();
        let payload = b"payload";
        storage
            .append_upload("org/app", &upload, payload)
            .await
            .unwrap();
        let digest = sha256_digest(payload);
        let size = storage
            .complete_upload("org/app", &upload, &digest, b"")
            .await
            .unwrap();
        assert_eq!(size, 7);
        clear_registry_env();
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn choose_storage_auto_falls_back_to_filesystem() {
        let _guard = env_lock().lock().unwrap();
        clear_registry_env();
        let dir = tempdir().unwrap();
        std::env::set_var("MICROVM_STORAGE_MODE", "auto");
        std::env::set_var("MICROVM_REGISTRY_DATA_DIR", dir.path());

        let storage = choose_storage().await.unwrap();
        let upload = storage.start_upload("org/fs").await.unwrap();
        storage
            .append_upload("org/fs", &upload, b"abc")
            .await
            .unwrap();
        storage
            .complete_upload(
                "org/fs",
                &upload,
                "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                b"",
            )
            .await
            .unwrap();
        let blob = storage
            .get_blob(
                "org/fs",
                "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(blob, b"abc");
        clear_registry_env();
    }
}
