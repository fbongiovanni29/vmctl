use std::{
    collections::HashSet,
    ffi::OsString,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use getrandom::getrandom;
use microvm_core::{
    MicrovmManifestV1, OciDescriptor, OciManifest, MICROVM_MANIFEST_MEDIA_TYPE,
    OCI_MANIFEST_MEDIA_TYPE, SIG_KEY_ALGORITHM, SIG_KEY_PUBLIC_KEY, SIG_KEY_SIGNATURE,
    SIG_KEY_SIGNED_DIGEST,
};
use microvm_storage::sha256_digest;
use reqwest::{header, Client, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::process::Command;

const LAYER_MEDIA_TYPE: &str = "application/vnd.microvm.layer.v1+tar";
const UPLOAD_CHUNK_BYTES: usize = 8 * 1024 * 1024;

pub(crate) mod backends;
mod runtime;

pub use runtime::{
    exec_instance, follow_instance_logs, follow_run_logs, inspect_instance, instance_logs,
    list_events, list_instances, prune_runtime, remove_instance, run_instance, runtime_disk_usage,
    snapshot_instance, stop_instance, DiskUsage, ExecOptions, HypervisorBackend, InstanceState,
    InstanceSummary, LogsOptions, MountSpec, PortMapping, PruneSummary, RemoveOptions, RunLogMode,
    RunOptions, SecretSpec, StopOptions,
};

#[derive(Debug, Clone)]
pub struct PushOptions {
    pub registry: String,
    pub name: String,
    pub reference: String,
    pub file: PathBuf,
    pub microvm_manifest: PathBuf,
    pub sign_key: Option<PathBuf>,
    pub auth_token: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PullOptions {
    pub registry: String,
    pub name: String,
    pub reference: String,
    pub out_dir: PathBuf,
    pub verify_key: Option<PathBuf>,
    pub trust_policy: Option<PathBuf>,
    pub require_signature: bool,
    pub allow_unsigned: bool,
    pub auth_token: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BuildOptions {
    pub template: PathBuf,
    pub var_files: Vec<PathBuf>,
    pub packer_bin: Option<PathBuf>,
    pub artifact: Option<PathBuf>,
    pub microvm_manifest: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct ListTagsOptions {
    pub registry: String,
    pub name: String,
    pub auth_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalImageRecord {
    pub name: String,
    pub reference: String,
    pub manifest_digest: String,
    pub layers: Vec<String>,
    pub pulled_at_epoch_ms: u128,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImageCachePruneSummary {
    pub removed_records: usize,
    pub removed_blobs: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TrustPolicy {
    #[serde(default)]
    pub require_signature: bool,
    #[serde(default)]
    pub trusted_keys: Vec<TrustedKey>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TrustedKey {
    pub name: String,
    pub path: Option<PathBuf>,
    pub public_key: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RegistryDoctorOptions {
    pub registry: Option<String>,
    pub timeout_secs: u64,
}

#[derive(Debug, Clone)]
pub struct DoctorCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct RegistryDoctorReport {
    pub ok: bool,
    pub checks: Vec<DoctorCheck>,
}

pub async fn push_image(options: PushOptions) -> Result<String> {
    let blob = tokio::fs::read(&options.file)
        .await
        .with_context(|| format!("failed to read input file {}", options.file.display()))?;
    let blob_digest = sha256_digest(&blob);

    let microvm_manifest_payload = tokio::fs::read(&options.microvm_manifest)
        .await
        .with_context(|| {
            format!(
                "failed to read microvm manifest {}",
                options.microvm_manifest.display()
            )
        })?;
    let microvm_manifest = MicrovmManifestV1::from_json_bytes(&microvm_manifest_payload)?;
    microvm_manifest.validate_against_rootfs_blob(&blob_digest, blob.len() as u64)?;
    let microvm_manifest_digest = sha256_digest(&microvm_manifest_payload);

    let client = Client::new();
    let base = trim_registry(&options.registry);

    upload_blob(
        &client,
        &base,
        &options.name,
        &blob_digest,
        blob,
        options.auth_token.as_deref(),
    )
    .await?;
    upload_blob(
        &client,
        &base,
        &options.name,
        &microvm_manifest_digest,
        microvm_manifest_payload.clone(),
        options.auth_token.as_deref(),
    )
    .await?;

    let mut manifest = OciManifest {
        schema_version: 2,
        media_type: OCI_MANIFEST_MEDIA_TYPE.to_string(),
        config: Some(OciDescriptor {
            media_type: MICROVM_MANIFEST_MEDIA_TYPE.to_string(),
            digest: microvm_manifest_digest,
            size: microvm_manifest_payload.len(),
        }),
        layers: vec![OciDescriptor {
            media_type: LAYER_MEDIA_TYPE.to_string(),
            digest: blob_digest,
            size: microvm_manifest.rootfs.size as usize,
        }],
        annotations: None,
    };

    if let Some(key_path) = options.sign_key {
        apply_signature_annotations(&mut manifest, &key_path).await?;
    }

    let manifest_payload = serde_json::to_vec(&manifest).context("failed to encode manifest")?;
    let manifest_url = format!("{base}/v2/{}/manifests/{}", options.name, options.reference);
    let put_manifest =
        with_optional_bearer(client.put(manifest_url), options.auth_token.as_deref())
            .header(header::CONTENT_TYPE, OCI_MANIFEST_MEDIA_TYPE)
            .body(manifest_payload)
            .send()
            .await
            .context("failed to push manifest")?;
    ensure_status(put_manifest.status(), StatusCode::CREATED, "push manifest")?;

    let manifest_digest = response_header(&put_manifest, "Docker-Content-Digest")?;
    Ok(manifest_digest)
}

pub async fn pull_image(options: PullOptions) -> Result<Vec<PathBuf>> {
    let client = Client::new();
    let base = trim_registry(&options.registry);

    let manifest_url = format!("{base}/v2/{}/manifests/{}", options.name, options.reference);
    let manifest_resp =
        with_optional_bearer(client.get(manifest_url), options.auth_token.as_deref())
            .send()
            .await
            .context("failed to pull manifest")?;
    ensure_status(manifest_resp.status(), StatusCode::OK, "pull manifest")?;
    let manifest_digest = response_header(&manifest_resp, "Docker-Content-Digest")
        .unwrap_or_else(|_| "unknown".to_string());
    let manifest: OciManifest = manifest_resp
        .json()
        .await
        .context("failed to decode manifest json")?;

    let mut require_signature = options.require_signature;
    if options.verify_key.is_some() || options.trust_policy.is_some() || !options.allow_unsigned {
        require_signature = true;
    }

    if let Some(verify_key_path) = options.verify_key {
        verify_manifest_signature(&manifest, &verify_key_path).await?;
    } else if let Some(policy_path) = options.trust_policy {
        verify_manifest_with_policy(&manifest, &policy_path).await?;
    } else if require_signature && !manifest.has_signature() {
        bail!("signature required but manifest is unsigned");
    }

    tokio::fs::create_dir_all(&options.out_dir)
        .await
        .with_context(|| format!("failed to create output dir {}", options.out_dir.display()))?;

    let mut resolved_rootfs_name = "rootfs.img".to_string();
    if let Some(config) = &manifest.config {
        if config.media_type == MICROVM_MANIFEST_MEDIA_TYPE {
            let config_blob = pull_blob(
                &client,
                &base,
                &options.name,
                &config.digest,
                options.auth_token.as_deref(),
            )
            .await?;
            let parsed = MicrovmManifestV1::from_json_bytes(&config_blob)?;
            parsed.validate()?;
            let path = options.out_dir.join("microvm-manifest.json");
            tokio::fs::write(path, parsed.to_json_pretty()?.as_bytes())
                .await
                .context("failed to write microvm-manifest.json")?;
            if let Some(source) = parsed.rootfs.source {
                resolved_rootfs_name = Path::new(&source)
                    .file_name()
                    .and_then(|x| x.to_str())
                    .unwrap_or("rootfs.img")
                    .to_string();
            }
        }
    }

    let mut out_files = Vec::new();
    let mut layer_digests = Vec::new();
    for (index, layer) in manifest.layers.into_iter().enumerate() {
        layer_digests.push(layer.digest.clone());
        let bytes = pull_blob(
            &client,
            &base,
            &options.name,
            &layer.digest,
            options.auth_token.as_deref(),
        )
        .await?;
        store_blob_in_cache(&layer.digest, &bytes).await?;
        let file_name = if index == 0 {
            resolved_rootfs_name.clone()
        } else {
            format!("layer-{}.blob", sanitize_digest(&layer.digest))
        };
        let out_path = options.out_dir.join(file_name);
        tokio::fs::write(&out_path, &bytes)
            .await
            .with_context(|| format!("failed to write {}", out_path.display()))?;
        out_files.push(out_path);
    }
    record_cached_image(LocalImageRecord {
        name: options.name,
        reference: options.reference,
        manifest_digest,
        layers: layer_digests,
        pulled_at_epoch_ms: epoch_ms_now()?,
    })
    .await?;

    Ok(out_files)
}

pub async fn list_tags(options: ListTagsOptions) -> Result<Vec<String>> {
    let client = Client::new();
    let base = trim_registry(&options.registry);
    let url = format!("{base}/v2/{}/tags/list", options.name);

    let response = with_optional_bearer(client.get(url), options.auth_token.as_deref())
        .send()
        .await
        .context("failed to list tags")?;
    ensure_status(response.status(), StatusCode::OK, "list tags")?;

    #[derive(Deserialize)]
    struct TagsResponse {
        #[serde(default)]
        tags: Vec<String>,
    }

    let payload: TagsResponse = response
        .json()
        .await
        .context("failed to decode tags response")?;
    Ok(payload.tags)
}

pub async fn list_local_images() -> Result<Vec<LocalImageRecord>> {
    let mut records = read_image_index().await?;
    records.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.reference.cmp(&b.reference))
    });
    Ok(records)
}

pub async fn remove_local_image(name: &str, reference: &str) -> Result<bool> {
    let mut records = read_image_index().await?;
    let before = records.len();
    records.retain(|r| !(r.name == name && r.reference == reference));
    let removed = before != records.len();
    if removed {
        write_image_index(&records).await?;
        gc_image_blobs(records).await?;
    }
    Ok(removed)
}

pub async fn prune_local_images() -> Result<ImageCachePruneSummary> {
    let mut records = read_image_index().await?;
    let before_records = records.len();
    records.retain(|record| !record.layers.is_empty() && !record.name.is_empty());
    write_image_index(&records).await?;
    let removed_blobs = gc_image_blobs(records.clone()).await?;
    Ok(ImageCachePruneSummary {
        removed_records: before_records.saturating_sub(records.len()),
        removed_blobs,
    })
}

pub async fn local_image_cache_du() -> Result<u64> {
    dir_size(image_cache_root()?).await
}

pub async fn generate_keypair(sign_key_path: PathBuf, verify_key_path: PathBuf) -> Result<()> {
    let mut seed = [0u8; 32];
    getrandom(&mut seed).map_err(|err| anyhow!("failed to generate random seed: {err}"))?;
    let signing_key = SigningKey::from_bytes(&seed);
    let verify_key = signing_key.verifying_key();

    tokio::fs::write(sign_key_path, STANDARD.encode(signing_key.to_bytes()))
        .await
        .context("failed to write signing key file")?;
    tokio::fs::write(verify_key_path, STANDARD.encode(verify_key.to_bytes()))
        .await
        .context("failed to write verify key file")?;
    Ok(())
}

pub async fn run_packer_build(options: BuildOptions) -> Result<()> {
    if !options.template.exists() {
        bail!("packer template not found: {}", options.template.display());
    }

    let packer_bin = resolve_packer_bin(options.packer_bin.as_deref())?;
    println!(
        "running: {} init {}",
        packer_bin.display(),
        options.template.display()
    );
    let init = Command::new(&packer_bin)
        .arg("init")
        .arg(&options.template)
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .await
        .with_context(|| format!("failed to execute packer binary {}", packer_bin.display()))?;
    if !init.success() {
        bail!("packer init failed (status {init})");
    }

    let args = packer_build_args(&options.template, &options.var_files);
    let rendered_args = args
        .iter()
        .map(|a| a.to_string_lossy().to_string())
        .collect::<Vec<_>>()
        .join(" ");
    println!("running: {} {rendered_args}", packer_bin.display());
    let output = Command::new(&packer_bin)
        .args(args)
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .await
        .with_context(|| format!("failed to execute packer binary {}", packer_bin.display()))?;

    if !output.success() {
        bail!("packer build failed (status {output})");
    }

    if let Some(artifact_path) = options.artifact {
        let metadata = tokio::fs::metadata(&artifact_path)
            .await
            .with_context(|| format!("failed to stat artifact {}", artifact_path.display()))?;
        println!(
            "build artifact: path={}, size={} bytes",
            artifact_path.display(),
            metadata.len(),
        );
        println!(
            "digest skipped for large image performance; run `sha256sum {}` if needed",
            artifact_path.display()
        );
    }

    if let Some(manifest_path) = options.microvm_manifest {
        let payload = tokio::fs::read(&manifest_path).await.with_context(|| {
            format!(
                "failed to read microvm manifest {}",
                manifest_path.display()
            )
        })?;
        let manifest = MicrovmManifestV1::from_json_bytes(&payload)?;
        manifest.validate()?;
        println!("validated microvm manifest: {}", manifest_path.display());
    }

    Ok(())
}

pub async fn registry_doctor(options: RegistryDoctorOptions) -> Result<RegistryDoctorReport> {
    let timeout = Duration::from_secs(options.timeout_secs.max(1));
    let client = Client::builder().timeout(timeout).build()?;
    let mut checks = Vec::new();

    let storage_mode = std::env::var("MICROVM_STORAGE_MODE").unwrap_or_else(|_| "auto".to_string());
    let normalized_mode = storage_mode.to_lowercase();
    let supported = ["auto", "fs", "memory", "s3", "gcs", "azblob"];
    checks.push(DoctorCheck {
        name: "storage-mode".to_string(),
        ok: supported.contains(&normalized_mode.as_str()),
        detail: format!("MICROVM_STORAGE_MODE={storage_mode}"),
    });

    if let Some(registry) = options.registry.as_deref() {
        let base = trim_registry(registry);
        checks.push(probe_url(&client, "registry-health", &format!("{base}/health")).await);
    }

    let s3 = load_s3_env();
    let gcs = load_gcs_env();
    let azblob = load_azblob_env();

    checks.extend(validate_backend_env(
        "s3",
        &normalized_mode,
        &["MICROVM_S3_BUCKET"],
        &s3,
    ));
    checks.extend(validate_backend_env(
        "gcs",
        &normalized_mode,
        &["MICROVM_GCS_BUCKET"],
        &gcs,
    ));
    checks.extend(validate_backend_env(
        "azblob",
        &normalized_mode,
        &["MICROVM_AZBLOB_CONTAINER", "MICROVM_AZBLOB_ENDPOINT"],
        &azblob,
    ));

    if let Some(endpoint) = s3.get("MICROVM_S3_ENDPOINT") {
        checks.push(probe_url(&client, "s3-endpoint", endpoint).await);
    }

    if gcs.contains_key("MICROVM_GCS_BUCKET") {
        let endpoint = gcs
            .get("MICROVM_GCS_ENDPOINT")
            .cloned()
            .unwrap_or_else(|| "https://storage.googleapis.com".to_string());
        checks.push(probe_url(&client, "gcs-endpoint", &endpoint).await);
    }

    if let Some(endpoint) = azblob.get("MICROVM_AZBLOB_ENDPOINT") {
        checks.push(probe_url(&client, "azblob-endpoint", endpoint).await);
    }

    if normalized_mode == "auto"
        && !s3.contains_key("MICROVM_S3_BUCKET")
        && !gcs.contains_key("MICROVM_GCS_BUCKET")
        && !azblob.contains_key("MICROVM_AZBLOB_CONTAINER")
    {
        checks.push(DoctorCheck {
            name: "auto-mode-selection".to_string(),
            ok: true,
            detail: "no object-store env configured; registry will use filesystem fallback"
                .to_string(),
        });
    }

    let ok = checks.iter().all(|check| check.ok);
    Ok(RegistryDoctorReport { ok, checks })
}

async fn upload_blob(
    client: &Client,
    base: &str,
    name: &str,
    digest: &str,
    bytes: Vec<u8>,
    auth_token: Option<&str>,
) -> Result<()> {
    let start_url = format!("{base}/v2/{name}/blobs/uploads/");
    let start = with_optional_bearer(client.post(start_url), auth_token)
        .send()
        .await
        .context("failed to start blob upload")?;
    ensure_status(start.status(), StatusCode::ACCEPTED, "start blob upload")?;

    let location = response_header(&start, header::LOCATION.as_str())?;
    let upload_url = absolute_or_registry_path(base, &location);
    for chunk in bytes.chunks(UPLOAD_CHUNK_BYTES) {
        let patch = with_optional_bearer(client.patch(upload_url.clone()), auth_token)
            .body(chunk.to_vec())
            .send()
            .await
            .context("failed to patch blob upload")?;
        ensure_status(patch.status(), StatusCode::ACCEPTED, "patch blob upload")?;
    }

    let complete_url = format!("{upload_url}?digest={digest}");
    let complete = with_optional_bearer(client.put(complete_url), auth_token)
        .send()
        .await
        .context("failed to complete blob upload")?;
    ensure_status(
        complete.status(),
        StatusCode::CREATED,
        "complete blob upload",
    )?;
    Ok(())
}

async fn pull_blob(
    client: &Client,
    base: &str,
    name: &str,
    digest: &str,
    auth_token: Option<&str>,
) -> Result<Vec<u8>> {
    let blob_url = format!("{base}/v2/{name}/blobs/{digest}");
    let blob_resp = with_optional_bearer(client.get(blob_url), auth_token)
        .send()
        .await
        .context("failed to pull layer blob")?;
    ensure_status(blob_resp.status(), StatusCode::OK, "pull layer blob")?;
    let bytes = blob_resp
        .bytes()
        .await
        .context("failed to read blob body")?;
    Ok(bytes.to_vec())
}

fn resolve_packer_bin(custom: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = custom {
        if path.exists() {
            return Ok(path.to_path_buf());
        }
        bail!("specified packer binary does not exist: {}", path.display());
    }

    if let Some(found) = find_in_path("packer") {
        return Ok(found);
    }

    bail!("packer not found in PATH. Install Packer or pass --packer-bin <path>")
}

fn find_in_path(bin: &str) -> Option<PathBuf> {
    let path_env = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_env) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn packer_build_args(template: &Path, var_files: &[PathBuf]) -> Vec<OsString> {
    let mut args = Vec::new();
    args.push(OsString::from("build"));
    for var_file in var_files {
        args.push(OsString::from("-var-file"));
        args.push(var_file.as_os_str().to_owned());
    }
    args.push(template.as_os_str().to_owned());
    args
}

async fn apply_signature_annotations(manifest: &mut OciManifest, key_path: &PathBuf) -> Result<()> {
    let signing_key = load_signing_key(key_path).await?;
    let unsigned_digest = manifest_unsigned_digest(manifest)?;
    let signature = signing_key.sign(unsigned_digest.as_bytes());

    let mut annotations = manifest.annotations.clone().unwrap_or_default();
    annotations.insert(
        SIG_KEY_SIGNATURE.to_string(),
        STANDARD.encode(signature.to_bytes()),
    );
    annotations.insert(SIG_KEY_SIGNED_DIGEST.to_string(), unsigned_digest);
    annotations.insert(
        SIG_KEY_PUBLIC_KEY.to_string(),
        STANDARD.encode(signing_key.verifying_key().to_bytes()),
    );
    annotations.insert(SIG_KEY_ALGORITHM.to_string(), "ed25519".to_string());
    manifest.annotations = Some(annotations);
    Ok(())
}

async fn verify_manifest_signature(manifest: &OciManifest, key_path: &PathBuf) -> Result<()> {
    let verifying_key = load_verifying_key(key_path).await?;
    verify_manifest_with_verifying_key(manifest, &verifying_key)
}

async fn verify_manifest_with_policy(manifest: &OciManifest, policy_path: &PathBuf) -> Result<()> {
    let policy = load_trust_policy(policy_path).await?;
    if !manifest.has_signature() {
        if policy.require_signature {
            bail!("trust policy requires signatures but manifest is unsigned");
        }
        return Ok(());
    }

    if policy.trusted_keys.is_empty() {
        bail!("trust policy has no trusted keys configured");
    }

    for key in policy.trusted_keys {
        let verifying_key = load_verifying_key_from_policy_key(policy_path, &key).await?;
        if verify_manifest_with_verifying_key(manifest, &verifying_key).is_ok() {
            return Ok(());
        }
    }

    bail!("manifest signature did not match any trusted key")
}

fn verify_manifest_with_verifying_key(
    manifest: &OciManifest,
    verifying_key: &VerifyingKey,
) -> Result<()> {
    let annotations = manifest
        .annotations
        .as_ref()
        .ok_or_else(|| anyhow!("manifest signature metadata missing"))?;

    let signature_b64 = annotations
        .get(SIG_KEY_SIGNATURE)
        .ok_or_else(|| anyhow!("signature annotation missing"))?;
    let signed_digest = annotations
        .get(SIG_KEY_SIGNED_DIGEST)
        .ok_or_else(|| anyhow!("signed digest annotation missing"))?;

    let computed = manifest_unsigned_digest(manifest)?;
    if &computed != signed_digest {
        bail!("signed digest mismatch");
    }

    let signature_bytes = STANDARD
        .decode(signature_b64)
        .context("signature annotation is not valid base64")?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|err| anyhow!("invalid signature bytes: {err}"))?;
    verifying_key
        .verify(signed_digest.as_bytes(), &signature)
        .map_err(|err| anyhow!("signature verification failed: {err}"))?;

    Ok(())
}

fn manifest_unsigned_digest(manifest: &OciManifest) -> Result<String> {
    let mut unsigned = manifest.clone();
    unsigned.annotations = None;
    let payload = serde_json::to_vec(&unsigned).context("failed to encode unsigned manifest")?;
    Ok(sha256_digest(&payload))
}

async fn load_signing_key(path: &PathBuf) -> Result<SigningKey> {
    let content = tokio::fs::read_to_string(path)
        .await
        .with_context(|| format!("failed to read signing key {}", path.display()))?;
    let raw = STANDARD
        .decode(content.trim())
        .context("signing key must be base64 encoded 32-byte seed")?;
    let seed: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("signing key seed must be exactly 32 bytes"))?;
    Ok(SigningKey::from_bytes(&seed))
}

async fn load_verifying_key(path: &PathBuf) -> Result<VerifyingKey> {
    let content = tokio::fs::read_to_string(path)
        .await
        .with_context(|| format!("failed to read verify key {}", path.display()))?;
    let raw = STANDARD
        .decode(content.trim())
        .context("verify key must be base64 encoded 32-byte public key")?;
    let bytes: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("verify key must be exactly 32 bytes"))?;
    VerifyingKey::from_bytes(&bytes).map_err(|err| anyhow!("invalid verify key: {err}"))
}

async fn load_trust_policy(path: &PathBuf) -> Result<TrustPolicy> {
    let raw = tokio::fs::read_to_string(path)
        .await
        .with_context(|| format!("failed to read trust policy {}", path.display()))?;
    toml::from_str(&raw).context("failed to parse trust policy TOML")
}

async fn load_verifying_key_from_policy_key(
    policy_path: &Path,
    key: &TrustedKey,
) -> Result<VerifyingKey> {
    if let Some(path) = key.path.as_ref() {
        let resolved = if path.is_absolute() {
            path.clone()
        } else {
            policy_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(path)
        };
        return load_verifying_key(&resolved).await;
    }

    let Some(public_key_b64) = key.public_key.as_ref() else {
        bail!(
            "trusted key '{}' must define either path or public_key",
            key.name
        );
    };

    let raw = STANDARD
        .decode(public_key_b64.trim())
        .context("policy public_key must be base64 encoded 32-byte public key")?;
    let bytes: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("policy public_key must be exactly 32 bytes"))?;
    VerifyingKey::from_bytes(&bytes).map_err(|err| anyhow!("invalid policy verify key: {err}"))
}

fn ensure_status(got: StatusCode, want: StatusCode, op: &str) -> Result<()> {
    if got != want {
        bail!("{op} failed: got status {got}, expected {want}");
    }
    Ok(())
}

fn response_header(response: &reqwest::Response, key: &str) -> Result<String> {
    response
        .headers()
        .get(key)
        .ok_or_else(|| anyhow!("missing required header: {key}"))?
        .to_str()
        .context("invalid header value")
        .map(ToOwned::to_owned)
}

fn trim_registry(input: &str) -> String {
    input.trim_end_matches('/').to_string()
}

fn load_s3_env() -> std::collections::HashMap<String, String> {
    let keys = [
        "MICROVM_S3_BUCKET",
        "MICROVM_S3_REGION",
        "MICROVM_S3_ENDPOINT",
        "MICROVM_S3_ACCESS_KEY_ID",
        "MICROVM_S3_SECRET_ACCESS_KEY",
        "MICROVM_S3_PREFIX",
    ];
    load_env_keys(&keys)
}

fn load_gcs_env() -> std::collections::HashMap<String, String> {
    let keys = [
        "MICROVM_GCS_BUCKET",
        "MICROVM_GCS_ENDPOINT",
        "MICROVM_GCS_CREDENTIAL",
        "MICROVM_GCS_CREDENTIAL_PATH",
        "MICROVM_GCS_PREFIX",
    ];
    load_env_keys(&keys)
}

fn load_azblob_env() -> std::collections::HashMap<String, String> {
    let keys = [
        "MICROVM_AZBLOB_CONTAINER",
        "MICROVM_AZBLOB_ENDPOINT",
        "MICROVM_AZBLOB_ACCOUNT_NAME",
        "MICROVM_AZBLOB_ACCOUNT_KEY",
        "MICROVM_AZBLOB_PREFIX",
    ];
    load_env_keys(&keys)
}

fn load_env_keys(keys: &[&str]) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    for key in keys {
        if let Ok(value) = std::env::var(key) {
            if !value.trim().is_empty() {
                out.insert((*key).to_string(), value);
            }
        }
    }
    out
}

fn validate_backend_env(
    backend: &str,
    mode: &str,
    required: &[&str],
    present: &std::collections::HashMap<String, String>,
) -> Vec<DoctorCheck> {
    let mut checks = Vec::new();
    let required_set: HashSet<&str> = required.iter().copied().collect();
    let missing = required
        .iter()
        .filter(|key| !present.contains_key(**key))
        .map(|key| (*key).to_string())
        .collect::<Vec<_>>();
    let configured = required.iter().any(|key| present.contains_key(*key));
    if mode == backend || configured {
        checks.push(DoctorCheck {
            name: format!("{backend}-config"),
            ok: missing.is_empty(),
            detail: if missing.is_empty() {
                format!("{backend} required env present")
            } else {
                format!("missing required env: {}", missing.join(", "))
            },
        });
        let optional = present
            .keys()
            .filter(|key| !required_set.contains(key.as_str()))
            .cloned()
            .collect::<Vec<_>>();
        if !optional.is_empty() {
            checks.push(DoctorCheck {
                name: format!("{backend}-optional-env"),
                ok: true,
                detail: format!("optional env set: {}", optional.join(", ")),
            });
        }
    }
    checks
}

async fn probe_url(client: &Client, name: &str, url: &str) -> DoctorCheck {
    match client.get(url).send().await {
        Ok(resp) => DoctorCheck {
            name: name.to_string(),
            ok: true,
            detail: format!("{url} reachable (status {})", resp.status()),
        },
        Err(err) => DoctorCheck {
            name: name.to_string(),
            ok: false,
            detail: format!("{url} unreachable: {err}"),
        },
    }
}

fn absolute_or_registry_path(registry: &str, location: &str) -> String {
    if location.starts_with("http://") || location.starts_with("https://") {
        location.to_string()
    } else {
        format!("{registry}{location}")
    }
}

fn with_optional_bearer(
    builder: reqwest::RequestBuilder,
    auth_token: Option<&str>,
) -> reqwest::RequestBuilder {
    if let Some(token) = auth_token {
        builder.bearer_auth(token)
    } else {
        builder
    }
}

fn sanitize_digest(digest: &str) -> String {
    digest.replace(':', "_")
}

fn runtime_state_root() -> Result<PathBuf> {
    if let Ok(path) = std::env::var("MICROVM_STATE_DIR") {
        return Ok(PathBuf::from(path));
    }
    let home = dirs::home_dir().ok_or_else(|| anyhow!("failed to resolve home directory"))?;
    Ok(home.join(".microvm"))
}

fn image_cache_root() -> Result<PathBuf> {
    Ok(runtime_state_root()?.join("images"))
}

fn image_cache_index_path() -> Result<PathBuf> {
    Ok(image_cache_root()?.join("index.json"))
}

fn blob_cache_dir() -> Result<PathBuf> {
    Ok(image_cache_root()?.join("blobs"))
}

async fn store_blob_in_cache(digest: &str, bytes: &[u8]) -> Result<()> {
    let dir = blob_cache_dir()?;
    tokio::fs::create_dir_all(&dir)
        .await
        .with_context(|| format!("failed to create {}", dir.display()))?;
    let blob_path = dir.join(format!("{}.blob", sanitize_digest(digest)));
    if blob_path.exists() {
        return Ok(());
    }
    tokio::fs::write(&blob_path, bytes)
        .await
        .with_context(|| format!("failed to write {}", blob_path.display()))?;
    Ok(())
}

async fn read_image_index() -> Result<Vec<LocalImageRecord>> {
    let path = image_cache_index_path()?;
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = tokio::fs::read_to_string(&path)
        .await
        .with_context(|| format!("failed to read {}", path.display()))?;
    serde_json::from_str(&raw).with_context(|| format!("failed to parse {}", path.display()))
}

async fn write_image_index(records: &[LocalImageRecord]) -> Result<()> {
    let path = image_cache_index_path()?;
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let body = serde_json::to_vec_pretty(records).context("failed to encode image cache index")?;
    tokio::fs::write(&path, body)
        .await
        .with_context(|| format!("failed to write {}", path.display()))?;
    Ok(())
}

async fn record_cached_image(record: LocalImageRecord) -> Result<()> {
    let mut records = read_image_index().await?;
    records.retain(|r| !(r.name == record.name && r.reference == record.reference));
    records.push(record);
    write_image_index(&records).await
}

async fn gc_image_blobs(records: Vec<LocalImageRecord>) -> Result<usize> {
    let mut keep = std::collections::HashSet::new();
    for record in &records {
        for digest in &record.layers {
            keep.insert(format!("{}.blob", sanitize_digest(digest)));
        }
    }

    let dir = blob_cache_dir()?;
    if !dir.exists() {
        return Ok(0);
    }

    let mut removed = 0usize;
    let mut rd = tokio::fs::read_dir(&dir)
        .await
        .with_context(|| format!("failed to read {}", dir.display()))?;
    while let Some(entry) = rd.next_entry().await.context("failed to read dir entry")? {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if keep.contains(name) {
            continue;
        }
        tokio::fs::remove_file(&path)
            .await
            .with_context(|| format!("failed to remove {}", path.display()))?;
        removed += 1;
    }
    Ok(removed)
}

fn epoch_ms_now() -> Result<u128> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("clock before unix epoch")?
        .as_millis())
}

async fn dir_size(path: PathBuf) -> Result<u64> {
    if !path.exists() {
        return Ok(0);
    }
    let mut total = 0u64;
    let mut rd = tokio::fs::read_dir(&path)
        .await
        .with_context(|| format!("failed to read {}", path.display()))?;
    while let Some(entry) = rd.next_entry().await.context("failed to read dir entry")? {
        let meta = entry.metadata().await?;
        if meta.is_file() {
            total = total.saturating_add(meta.len());
        }
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn trim_registry_removes_trailing_slash() {
        assert_eq!(
            trim_registry("http://localhost:8080/"),
            "http://localhost:8080"
        );
    }

    #[test]
    fn absolute_or_registry_path_handles_relative() {
        assert_eq!(
            absolute_or_registry_path("http://localhost:8080", "/v2/x"),
            "http://localhost:8080/v2/x"
        );
    }

    #[test]
    fn sanitize_digest_replaces_colon() {
        assert_eq!(sanitize_digest("sha256:abcd"), "sha256_abcd");
    }

    #[tokio::test]
    async fn keygen_writes_base64_key_files() {
        let dir = tempdir().unwrap();
        let sign = dir.path().join("sign.key");
        let verify = dir.path().join("verify.key");

        generate_keypair(sign.clone(), verify.clone())
            .await
            .unwrap();

        let sign_raw = STANDARD
            .decode(tokio::fs::read_to_string(sign).await.unwrap().trim())
            .unwrap();
        let verify_raw = STANDARD
            .decode(tokio::fs::read_to_string(verify).await.unwrap().trim())
            .unwrap();

        assert_eq!(sign_raw.len(), 32);
        assert_eq!(verify_raw.len(), 32);
    }

    #[test]
    fn packer_build_args_includes_var_files_and_template() {
        let args = packer_build_args(
            Path::new("template.pkr.hcl"),
            &[
                PathBuf::from("vars/common.pkrvars.hcl"),
                PathBuf::from("vars/prod.pkrvars.hcl"),
            ],
        );
        let rendered: Vec<String> = args
            .iter()
            .map(|v| v.to_string_lossy().to_string())
            .collect();
        assert_eq!(
            rendered,
            vec![
                "build",
                "-var-file",
                "vars/common.pkrvars.hcl",
                "-var-file",
                "vars/prod.pkrvars.hcl",
                "template.pkr.hcl"
            ]
        );
    }

    #[test]
    fn validate_backend_env_reports_missing_required() {
        let present = std::collections::HashMap::new();
        let checks = validate_backend_env("s3", "s3", &["MICROVM_S3_BUCKET"], &present);
        assert_eq!(checks.len(), 1);
        assert!(!checks[0].ok);
    }

    #[test]
    fn validate_backend_env_succeeds_when_required_present() {
        let mut present = std::collections::HashMap::new();
        present.insert("MICROVM_GCS_BUCKET".to_string(), "bucket".to_string());
        let checks = validate_backend_env("gcs", "gcs", &["MICROVM_GCS_BUCKET"], &present);
        assert_eq!(checks.len(), 1);
        assert!(checks[0].ok);
    }
}
