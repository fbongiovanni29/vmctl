use std::{collections::HashMap, path::PathBuf, sync::Arc, time::SystemTime};

use axum::{
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use microvm_core::{MicrovmManifestV1, OciManifest, SIG_KEY_SIGNATURE};
use microvm_storage::{sha256_digest, DynStorage, InMemoryStorage, StorageError};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::{DefaultOnRequest, DefaultOnResponse, TraceLayer};
use tracing::Level;
use uuid::Uuid;

const OCI_API_VERSION: &str = "registry/2.0";
const OCI_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
const OCI_BLOB_MEDIA_TYPE: &str = "application/octet-stream";
const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024 * 1024;

#[derive(Debug, Deserialize)]
struct ManifestEnvelope {
    #[serde(default)]
    config: Option<ManifestDescriptor>,
    #[serde(default)]
    layers: Vec<ManifestDescriptor>,
    #[serde(default)]
    annotations: HashMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct ManifestDescriptor {
    digest: String,
}

#[derive(Clone)]
pub struct RegistryState {
    storage: DynStorage,
    auth: AuthConfig,
    events: Arc<RwLock<Vec<RegistryEvent>>>,
    metrics: Arc<RwLock<RegistryMetrics>>,
    discovery: Arc<RwLock<HashMap<(String, String), DiscoveryEntry>>>,
    audit_log_path: Option<PathBuf>,
    policy: RegistryPolicyConfig,
    discovery_peers: Vec<String>,
    mirror_targets: Vec<String>,
    mirror_bearer_token: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct AuthConfig {
    write_bearer_token: Option<String>,
    scoped_write_tokens: HashMap<String, Vec<String>>,
    read_bearer_token: Option<String>,
    scoped_read_tokens: HashMap<String, Vec<String>>,
    jwt_hs256_secret: Option<String>,
    jwt_issuer: Option<String>,
    jwt_audience: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Default)]
pub struct RegistryPolicyConfig {
    #[serde(default)]
    pub default_require_signature: bool,
    #[serde(default)]
    pub repositories: Vec<RepositoryPolicy>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct RepositoryPolicy {
    pub name: String,
    #[serde(default)]
    pub require_signature: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct RegistryEvent {
    pub ts_epoch_ms: u128,
    pub request_id: String,
    pub action: String,
    pub name: Option<String>,
    pub reference: Option<String>,
    pub status: u16,
    pub message: String,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct RegistryMetrics {
    pub total_requests: u64,
    pub status_counts: HashMap<u16, u64>,
    pub action_counts: HashMap<String, u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiscoveryEntry {
    pub name: String,
    pub reference: String,
    pub manifest_digest: String,
    pub signed: bool,
    pub updated_epoch_ms: u128,
    pub source: String,
}

#[derive(Debug, Serialize)]
struct ImageInfoResponse {
    name: String,
    reference: String,
    manifest_digest: String,
    signed: bool,
    layer_digests: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    microvm_manifest: Option<MicrovmManifestV1>,
}

impl Default for RegistryState {
    fn default() -> Self {
        Self {
            storage: Arc::new(InMemoryStorage::new()),
            auth: AuthConfig::default(),
            events: Arc::new(RwLock::new(Vec::new())),
            metrics: Arc::new(RwLock::new(RegistryMetrics::default())),
            discovery: Arc::new(RwLock::new(HashMap::new())),
            audit_log_path: None,
            policy: RegistryPolicyConfig::default(),
            discovery_peers: Vec::new(),
            mirror_targets: Vec::new(),
            mirror_bearer_token: None,
        }
    }
}

impl RegistryState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_storage(storage: DynStorage) -> Self {
        Self {
            storage,
            auth: AuthConfig::default(),
            events: Arc::new(RwLock::new(Vec::new())),
            metrics: Arc::new(RwLock::new(RegistryMetrics::default())),
            discovery: Arc::new(RwLock::new(HashMap::new())),
            audit_log_path: None,
            policy: RegistryPolicyConfig::default(),
            discovery_peers: Vec::new(),
            mirror_targets: Vec::new(),
            mirror_bearer_token: None,
        }
    }

    pub fn with_storage_and_auth(storage: DynStorage, auth: AuthConfig) -> Self {
        Self {
            storage,
            auth,
            events: Arc::new(RwLock::new(Vec::new())),
            metrics: Arc::new(RwLock::new(RegistryMetrics::default())),
            discovery: Arc::new(RwLock::new(HashMap::new())),
            audit_log_path: None,
            policy: RegistryPolicyConfig::default(),
            discovery_peers: Vec::new(),
            mirror_targets: Vec::new(),
            mirror_bearer_token: None,
        }
    }

    pub fn with_storage_auth_and_policy(
        storage: DynStorage,
        auth: AuthConfig,
        policy: RegistryPolicyConfig,
    ) -> Self {
        Self {
            storage,
            auth,
            events: Arc::new(RwLock::new(Vec::new())),
            metrics: Arc::new(RwLock::new(RegistryMetrics::default())),
            discovery: Arc::new(RwLock::new(HashMap::new())),
            audit_log_path: None,
            policy,
            discovery_peers: Vec::new(),
            mirror_targets: Vec::new(),
            mirror_bearer_token: None,
        }
    }

    pub fn with_audit_log_path(mut self, path: Option<PathBuf>) -> Self {
        self.audit_log_path = path;
        self
    }

    pub fn with_discovery_peers(mut self, peers: Vec<String>) -> Self {
        self.discovery_peers = peers;
        self
    }

    pub fn with_mirror_targets(
        mut self,
        targets: Vec<String>,
        bearer_token: Option<String>,
    ) -> Self {
        self.mirror_targets = targets;
        self.mirror_bearer_token = bearer_token;
        self
    }

    pub async fn put_manifest(
        &self,
        name: impl Into<String>,
        reference: impl Into<String>,
        digest: impl Into<String>,
        body: impl Into<Vec<u8>>,
    ) {
        let _ = self
            .storage
            .put_manifest(
                &name.into(),
                &reference.into(),
                &digest.into(),
                OCI_MANIFEST_MEDIA_TYPE,
                body.into(),
            )
            .await;
    }

    pub async fn put_blob(
        &self,
        name: impl Into<String>,
        digest: impl Into<String>,
        body: impl Into<Vec<u8>>,
    ) {
        let _ = self
            .storage
            .put_blob(&name.into(), &digest.into(), body.into())
            .await;
    }
}

impl AuthConfig {
    pub fn none() -> Self {
        Self::default()
    }

    pub fn write_bearer(token: impl Into<String>) -> Self {
        Self {
            write_bearer_token: Some(token.into()),
            scoped_write_tokens: HashMap::new(),
            read_bearer_token: None,
            scoped_read_tokens: HashMap::new(),
            jwt_hs256_secret: None,
            jwt_issuer: None,
            jwt_audience: None,
        }
    }

    pub fn read_bearer(token: impl Into<String>) -> Self {
        Self {
            write_bearer_token: None,
            scoped_write_tokens: HashMap::new(),
            read_bearer_token: Some(token.into()),
            scoped_read_tokens: HashMap::new(),
            jwt_hs256_secret: None,
            jwt_issuer: None,
            jwt_audience: None,
        }
    }

    pub fn with_scoped_tokens(mut self, scoped: HashMap<String, Vec<String>>) -> Self {
        self.scoped_write_tokens = scoped;
        self
    }

    pub fn with_scoped_read_tokens(mut self, scoped: HashMap<String, Vec<String>>) -> Self {
        self.scoped_read_tokens = scoped;
        self
    }

    pub fn with_read_bearer(mut self, token: Option<String>) -> Self {
        self.read_bearer_token = token;
        self
    }

    pub fn with_jwt_hs256(
        mut self,
        secret: Option<String>,
        issuer: Option<String>,
        audience: Option<String>,
    ) -> Self {
        self.jwt_hs256_secret = secret;
        self.jwt_issuer = issuer;
        self.jwt_audience = audience;
        self
    }
}

impl RegistryPolicyConfig {
    pub fn requires_signature(&self, repository_name: &str) -> bool {
        for rule in &self.repositories {
            if let Some(prefix) = rule.name.strip_suffix('*') {
                if repository_name.starts_with(prefix) {
                    return rule.require_signature;
                }
            } else if repository_name == rule.name {
                return rule.require_signature;
            }
        }
        self.default_require_signature
    }
}

pub fn build_app() -> Router {
    build_app_with_state(RegistryState::new())
}

pub fn build_app_with_state(state: RegistryState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/metrics", get(metrics_text))
        .route("/v1/metrics", get(v1_metrics))
        .route("/v1/audit", get(v1_audit_logs))
        .route("/v1/discovery/images", get(v1_discovery_images))
        .route("/ui", get(ui_index_authed))
        .route("/v2/", get(v2_ping).head(v2_ping))
        .route("/v1/images/:name/:reference", get(v1_get_image))
        .route("/v1/images/:name/:reference/logs", get(v1_get_image_logs))
        .route(
            "/v2/*path",
            get(v2_get_resource)
                .head(v2_head_resource)
                .post(v2_post_resource)
                .patch(v2_patch_resource)
                .put(v2_put_resource),
        )
        .layer(
            TraceLayer::new_for_http()
                .on_request(DefaultOnRequest::new().level(Level::INFO))
                .on_response(DefaultOnResponse::new().level(Level::INFO)),
        )
        .layer(DefaultBodyLimit::disable())
        .layer(RequestBodyLimitLayer::new(max_body_bytes()))
        .with_state(state)
}

fn max_body_bytes() -> usize {
    std::env::var("MICROVM_REGISTRY_MAX_BODY_BYTES")
        .ok()
        .and_then(|raw| raw.parse::<usize>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(DEFAULT_MAX_BODY_BYTES)
}

async fn health() -> &'static str {
    "ok"
}

async fn v2_ping() -> impl IntoResponse {
    let mut headers = api_headers();
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    (StatusCode::OK, headers)
}

async fn metrics_text(State(state): State<RegistryState>, headers: HeaderMap) -> Response {
    if let Some(resp) = authorize_read(&state.auth, &headers, None) {
        return resp;
    }
    let metrics = state.metrics.read().await.clone();
    let mut out = String::new();
    out.push_str(&format!(
        "microvm_registry_requests_total {}\n",
        metrics.total_requests
    ));
    for (status, count) in metrics.status_counts {
        out.push_str(&format!(
            "microvm_registry_response_status_total{{status=\"{status}\"}} {count}\n"
        ));
    }
    for (action, count) in metrics.action_counts {
        out.push_str(&format!(
            "microvm_registry_action_total{{action=\"{}\"}} {}\n",
            action.replace('"', "_"),
            count
        ));
    }
    (StatusCode::OK, out).into_response()
}

async fn v1_metrics(State(state): State<RegistryState>, headers: HeaderMap) -> Response {
    if let Some(resp) = authorize_read(&state.auth, &headers, None) {
        return resp;
    }
    let metrics = state.metrics.read().await.clone();
    (StatusCode::OK, Json(metrics)).into_response()
}

#[derive(Debug, Deserialize)]
struct AuditQuery {
    lines: Option<usize>,
}

async fn v1_audit_logs(
    State(state): State<RegistryState>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Response {
    if let Some(resp) = authorize_read(&state.auth, &headers, None) {
        return resp;
    }
    let events = state.events.read().await;
    let mut payload = events.clone();
    if let Some(lines) = query.lines {
        if payload.len() > lines {
            payload = payload.split_off(payload.len() - lines);
        }
    }
    (StatusCode::OK, Json(payload)).into_response()
}

#[derive(Debug, Deserialize)]
struct DiscoveryQuery {
    q: Option<String>,
    include_peers: Option<bool>,
}

async fn v1_discovery_images(
    State(state): State<RegistryState>,
    headers: HeaderMap,
    Query(query): Query<DiscoveryQuery>,
) -> Response {
    if let Some(resp) = authorize_read(&state.auth, &headers, None) {
        return resp;
    }
    let mut out = {
        let discovery = state.discovery.read().await;
        discovery.values().cloned().collect::<Vec<_>>()
    };

    if query.include_peers.unwrap_or(true) && !state.discovery_peers.is_empty() {
        let peer_entries = fetch_peer_discovery(&state.discovery_peers).await;
        out.extend(peer_entries);
    }

    if let Some(q) = query.q.as_deref() {
        let needle = q.to_lowercase();
        out.retain(|entry| {
            entry.name.to_lowercase().contains(&needle)
                || entry.reference.to_lowercase().contains(&needle)
                || entry.manifest_digest.to_lowercase().contains(&needle)
        });
    }

    out.sort_by(|a, b| {
        b.updated_epoch_ms
            .cmp(&a.updated_epoch_ms)
            .then_with(|| a.name.cmp(&b.name))
    });
    (StatusCode::OK, Json(out)).into_response()
}

async fn ui_index() -> Response {
    let html = r#"<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>MicroVM Registry Explorer</title>
    <style>
      :root { --bg: #f6f7fb; --card: #ffffff; --text: #10131a; --muted: #5c667a; --acc: #00a68a; }
      body { font-family: "SF Pro Text", "Segoe UI", sans-serif; margin: 0; background: linear-gradient(135deg,#eef4ff,#f7fbff 40%,#ecfff8); color: var(--text); }
      .wrap { max-width: 980px; margin: 0 auto; padding: 24px; }
      .hero { display: flex; gap: 12px; align-items: center; justify-content: space-between; margin-bottom: 16px; }
      .title { font-size: 24px; font-weight: 700; letter-spacing: .2px; }
      .muted { color: var(--muted); font-size: 14px; }
      .search { width: 100%; padding: 12px 14px; border-radius: 12px; border: 1px solid #d6deef; background: #fff; font-size: 14px; }
      .card { background: var(--card); border: 1px solid #dde3ef; border-radius: 14px; padding: 14px; margin-top: 12px; box-shadow: 0 4px 14px rgba(8,28,76,.06); }
      .line { display: flex; justify-content: space-between; gap: 8px; }
      .name { font-weight: 650; }
      .chip { background: #eef8f6; border: 1px solid #c7ebe4; color: #097a67; border-radius: 999px; padding: 2px 9px; font-size: 12px; }
      code { font-family: "SF Mono", "JetBrains Mono", monospace; font-size: 12px; color: #31415f; }
    </style>
  </head>
  <body>
    <div class="wrap">
      <div class="hero">
        <div>
          <div class="title">MicroVM Registry Explorer</div>
          <div class="muted">Discover local + federated images across configured peers</div>
        </div>
      </div>
      <input id="q" class="search" placeholder="Search by name, tag, digest..." />
      <div id="list"></div>
    </div>
    <script>
      const q = document.getElementById('q');
      const list = document.getElementById('list');
      async function render() {
        const query = encodeURIComponent(q.value || '');
        const res = await fetch('/v1/discovery/images?q=' + query + '&include_peers=true');
        const items = await res.json();
        list.innerHTML = '';
        for (const item of items) {
          const card = document.createElement('div');
          card.className = 'card';
          const top = document.createElement('div');
          top.className = 'line';
          const name = document.createElement('div');
          name.className = 'name';
          name.textContent = `${item.name}:${item.reference}`;
          const chip = document.createElement('div');
          chip.className = 'chip';
          chip.textContent = item.signed ? 'signed' : 'unsigned';
          top.appendChild(name);
          top.appendChild(chip);
          const source = document.createElement('div');
          source.className = 'muted';
          source.textContent = `source: ${item.source}`;
          const digestWrap = document.createElement('div');
          const digest = document.createElement('code');
          digest.textContent = item.manifest_digest;
          digestWrap.appendChild(digest);
          card.appendChild(top);
          card.appendChild(source);
          card.appendChild(digestWrap);
          list.appendChild(card);
        }
      }
      q.addEventListener('input', () => render());
      render();
    </script>
  </body>
</html>"#;
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    (StatusCode::OK, headers, html).into_response()
}

async fn ui_index_authed(State(state): State<RegistryState>, headers: HeaderMap) -> Response {
    if let Some(resp) = authorize_read(&state.auth, &headers, None) {
        return resp;
    }
    ui_index().await
}

async fn v1_get_image(
    State(state): State<RegistryState>,
    headers: HeaderMap,
    Path((name, reference)): Path<(String, String)>,
) -> Response {
    let request_id = Uuid::new_v4().to_string();
    if let Some(resp) = authorize_read(&state.auth, &headers, Some(name.as_str())) {
        return finalize_response(
            state,
            request_id,
            resp,
            "v1.get-image",
            Some(name),
            Some(reference),
            "read unauthorized",
        )
        .await;
    }
    let response = match state.storage.get_manifest(&name, &reference).await {
        Ok(Some(record)) => match serde_json::from_slice::<OciManifest>(&record.body) {
            Ok(manifest) => {
                let mut microvm_manifest = None;
                if let Some(config) = &manifest.config {
                    if let Ok(Some(payload)) = state.storage.get_blob(&name, &config.digest).await {
                        microvm_manifest = MicrovmManifestV1::from_json_bytes(&payload).ok();
                    }
                }
                let body = Json(ImageInfoResponse {
                    name: name.clone(),
                    reference: reference.clone(),
                    manifest_digest: record.digest,
                    signed: manifest.has_signature(),
                    layer_digests: manifest.layers.into_iter().map(|l| l.digest).collect(),
                    microvm_manifest,
                });
                (StatusCode::OK, body).into_response()
            }
            Err(_) => v2_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "MANIFEST_INVALID",
                "manifest decode failed",
            ),
        },
        Ok(None) => v2_error(
            StatusCode::NOT_FOUND,
            "MANIFEST_UNKNOWN",
            "manifest unknown",
        ),
        Err(err) => storage_error_response(err),
    };
    finalize_response(
        state,
        request_id,
        response,
        "v1.get-image",
        Some(name),
        Some(reference),
        "image info",
    )
    .await
}

async fn v1_get_image_logs(
    State(state): State<RegistryState>,
    headers: HeaderMap,
    Path((name, reference)): Path<(String, String)>,
) -> Response {
    let request_id = Uuid::new_v4().to_string();
    if let Some(resp) = authorize_read(&state.auth, &headers, Some(name.as_str())) {
        return finalize_response(
            state,
            request_id,
            resp,
            "v1.get-logs",
            Some(name),
            Some(reference),
            "read unauthorized",
        )
        .await;
    }
    let events = state.events.read().await;
    let filtered = events
        .iter()
        .filter(|event| {
            event.name.as_deref() == Some(name.as_str())
                && event.reference.as_deref() == Some(reference.as_str())
        })
        .cloned()
        .collect::<Vec<_>>();
    drop(events);

    let response = (StatusCode::OK, Json(filtered)).into_response();
    finalize_response(
        state,
        request_id,
        response,
        "v1.get-logs",
        Some(name),
        Some(reference),
        "image logs",
    )
    .await
}

async fn v2_get_resource(
    State(state): State<RegistryState>,
    Path(path): Path<String>,
    headers: HeaderMap,
) -> Response {
    handle_v2_resource(state, path, Method::GET, headers, None, HashMap::new()).await
}

async fn v2_head_resource(
    State(state): State<RegistryState>,
    Path(path): Path<String>,
    headers: HeaderMap,
) -> Response {
    handle_v2_resource(state, path, Method::HEAD, headers, None, HashMap::new()).await
}

async fn v2_post_resource(
    State(state): State<RegistryState>,
    Path(path): Path<String>,
    headers: HeaderMap,
) -> Response {
    handle_v2_resource(state, path, Method::POST, headers, None, HashMap::new()).await
}

async fn v2_patch_resource(
    State(state): State<RegistryState>,
    Path(path): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_v2_resource(
        state,
        path,
        Method::PATCH,
        headers,
        Some(body),
        HashMap::new(),
    )
    .await
}

async fn v2_put_resource(
    State(state): State<RegistryState>,
    Path(path): Path<String>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    handle_v2_resource(state, path, Method::PUT, headers, Some(body), query).await
}

async fn handle_v2_resource(
    state: RegistryState,
    path: String,
    method: Method,
    headers: HeaderMap,
    body: Option<Bytes>,
    query: HashMap<String, String>,
) -> Response {
    let request_id = Uuid::new_v4().to_string();
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        let response = v2_error(StatusCode::NOT_FOUND, "NAME_UNKNOWN", "name unknown");
        return finalize_response(
            state,
            request_id,
            response,
            "v2.unknown",
            None,
            None,
            "name unknown",
        )
        .await;
    }

    let response = match method {
        Method::GET | Method::HEAD => {
            let repository = repository_from_segments(&segments);
            if let Some(resp) = authorize_read(&state.auth, &headers, repository.as_deref()) {
                resp
            } else {
                handle_read(&state, segments, method.clone()).await
            }
        }
        Method::POST => handle_post(&state, segments, headers).await,
        Method::PATCH => handle_patch(&state, segments, headers, body.unwrap_or_default()).await,
        Method::PUT => handle_put(&state, segments, headers, query, body.unwrap_or_default()).await,
        _ => v2_error(
            StatusCode::METHOD_NOT_ALLOWED,
            "UNSUPPORTED",
            "method not allowed",
        ),
    };
    let (name, reference) = extract_name_reference(&path);
    finalize_response(
        state,
        request_id,
        response,
        &format!("v2.{}", method.as_str().to_lowercase()),
        name,
        reference,
        &format!("{method} /v2/{path}"),
    )
    .await
}

async fn handle_read(state: &RegistryState, segments: Vec<&str>, method: Method) -> Response {
    if let Some(name) = split_tags_list(&segments) {
        return match state.storage.list_tags(&name).await {
            Ok(tags) => {
                let body = serde_json::json!({ "name": name, "tags": tags });
                let payload = body.to_string();
                let mut headers = api_headers();
                headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
                insert_header(
                    &mut headers,
                    header::CONTENT_LENGTH.as_str(),
                    &payload.len().to_string(),
                );
                if method == Method::HEAD {
                    (StatusCode::OK, headers, Body::empty()).into_response()
                } else {
                    (StatusCode::OK, headers, payload).into_response()
                }
            }
            Err(err) => storage_error_response(err),
        };
    }

    if let Some((name, reference)) = split_resource(&segments, "manifests") {
        return match state.storage.get_manifest(&name, &reference).await {
            Ok(Some(record)) => {
                let mut headers = api_headers();
                insert_header(&mut headers, "Docker-Content-Digest", &record.digest);
                insert_header(
                    &mut headers,
                    header::CONTENT_TYPE.as_str(),
                    &record.media_type,
                );
                insert_header(
                    &mut headers,
                    header::CONTENT_LENGTH.as_str(),
                    &record.body.len().to_string(),
                );

                if method == Method::HEAD {
                    (StatusCode::OK, headers, Body::empty()).into_response()
                } else {
                    (StatusCode::OK, headers, Body::from(record.body)).into_response()
                }
            }
            Ok(None) => v2_error(
                StatusCode::NOT_FOUND,
                "MANIFEST_UNKNOWN",
                "manifest unknown",
            ),
            Err(err) => storage_error_response(err),
        };
    }

    if let Some((name, digest)) = split_resource(&segments, "blobs") {
        return match state.storage.get_blob(&name, &digest).await {
            Ok(Some(blob)) => {
                let mut headers = api_headers();
                insert_header(&mut headers, "Docker-Content-Digest", &digest);
                headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static(OCI_BLOB_MEDIA_TYPE),
                );
                insert_header(
                    &mut headers,
                    header::CONTENT_LENGTH.as_str(),
                    &blob.len().to_string(),
                );

                if method == Method::HEAD {
                    (StatusCode::OK, headers, Body::empty()).into_response()
                } else {
                    (StatusCode::OK, headers, Body::from(blob)).into_response()
                }
            }
            Ok(None) => v2_error(StatusCode::NOT_FOUND, "BLOB_UNKNOWN", "blob unknown"),
            Err(err) => storage_error_response(err),
        };
    }

    if let Some((name, upload_id)) = split_upload_session(&segments) {
        return match state.storage.upload_len(&name, &upload_id).await {
            Ok(Some(len)) => upload_status_response(StatusCode::NO_CONTENT, &name, &upload_id, len),
            Ok(None) => v2_error(
                StatusCode::NOT_FOUND,
                "BLOB_UPLOAD_UNKNOWN",
                "blob upload unknown",
            ),
            Err(err) => storage_error_response(err),
        };
    }

    v2_error(StatusCode::NOT_FOUND, "NAME_UNKNOWN", "name unknown")
}

async fn upsert_discovery_entry(
    state: &RegistryState,
    name: &str,
    reference: &str,
    digest: &str,
    signed: bool,
    source: &str,
) {
    let updated_epoch_ms = SystemTime::UNIX_EPOCH
        .elapsed()
        .map(|d| d.as_millis())
        .unwrap_or_default();
    let mut discovery = state.discovery.write().await;
    discovery.insert(
        (name.to_string(), reference.to_string()),
        DiscoveryEntry {
            name: name.to_string(),
            reference: reference.to_string(),
            manifest_digest: digest.to_string(),
            signed,
            updated_epoch_ms,
            source: source.to_string(),
        },
    );
}

async fn fetch_peer_discovery(peers: &[String]) -> Vec<DiscoveryEntry> {
    let client = reqwest::Client::new();
    let mut out = Vec::new();
    for peer in peers {
        let url = format!(
            "{}/v1/discovery/images?include_peers=false",
            peer.trim_end_matches('/')
        );
        if let Ok(response) = client.get(&url).send().await {
            if let Ok(entries) = response.json::<Vec<DiscoveryEntry>>().await {
                out.extend(entries);
            }
        }
    }
    out
}

async fn replicate_manifest_to_mirrors(
    state: RegistryState,
    name: String,
    reference: String,
    manifest: ManifestEnvelope,
    manifest_body: Vec<u8>,
) {
    let mut digests = manifest
        .layers
        .iter()
        .map(|layer| layer.digest.clone())
        .collect::<Vec<_>>();
    if let Some(config) = manifest.config {
        digests.push(config.digest);
    }
    let client = reqwest::Client::new();
    for target in state.mirror_targets {
        for digest in &digests {
            let blob = match state.storage.get_blob(&name, digest).await {
                Ok(Some(blob)) => blob,
                _ => continue,
            };
            if let Err(err) = mirror_upload_blob(
                &client,
                &target,
                &name,
                digest,
                blob,
                state.mirror_bearer_token.as_deref(),
            )
            .await
            {
                tracing::warn!(mirror = %target, %name, %digest, error = %err, "mirror blob upload failed");
                continue;
            }
        }
        if let Err(err) = mirror_put_manifest(
            &client,
            &target,
            &name,
            &reference,
            manifest_body.clone(),
            state.mirror_bearer_token.as_deref(),
        )
        .await
        {
            tracing::warn!(mirror = %target, %name, %reference, error = %err, "mirror manifest push failed");
        }
    }
}

async fn mirror_upload_blob(
    client: &reqwest::Client,
    target: &str,
    name: &str,
    digest: &str,
    blob: Vec<u8>,
    bearer: Option<&str>,
) -> anyhow::Result<()> {
    let base = target.trim_end_matches('/');
    let base_url =
        Url::parse(base).map_err(|err| anyhow::anyhow!("invalid mirror target URL: {err}"))?;
    let mut start = client.post(format!("{base}/v2/{name}/blobs/uploads/"));
    if let Some(token) = bearer {
        start = start.bearer_auth(token);
    }
    let start = start.send().await?;
    if !start.status().is_success() {
        anyhow::bail!("start upload failed with {}", start.status());
    }
    let location = start
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    if location.is_empty() {
        anyhow::bail!("mirror location header missing");
    }
    let upload_url = mirror_followup_url(&base_url, &location)?;
    let mut patch = client.patch(&upload_url).body(blob);
    if let Some(token) = bearer {
        patch = patch.bearer_auth(token);
    }
    let patch = patch.send().await?;
    if !patch.status().is_success() {
        anyhow::bail!("patch upload failed with {}", patch.status());
    }
    let mut complete = client.put(format!("{upload_url}?digest={digest}"));
    if let Some(token) = bearer {
        complete = complete.bearer_auth(token);
    }
    let complete = complete.send().await?;
    if !complete.status().is_success() {
        anyhow::bail!("complete upload failed with {}", complete.status());
    }
    Ok(())
}

fn mirror_followup_url(base: &Url, location: &str) -> anyhow::Result<String> {
    let location = location.trim();
    if location.is_empty() {
        anyhow::bail!("mirror location header missing");
    }
    if location.starts_with("http://") || location.starts_with("https://") {
        let parsed = Url::parse(location)
            .map_err(|err| anyhow::anyhow!("invalid mirror location URL: {err}"))?;
        if parsed.scheme() != base.scheme()
            || parsed.host_str() != base.host_str()
            || parsed.port_or_known_default() != base.port_or_known_default()
        {
            anyhow::bail!("mirror location host mismatch");
        }
        return Ok(parsed.to_string());
    }
    base.join(location)
        .map(|url| url.to_string())
        .map_err(|err| anyhow::anyhow!("invalid mirror relative location: {err}"))
}

async fn mirror_put_manifest(
    client: &reqwest::Client,
    target: &str,
    name: &str,
    reference: &str,
    manifest_body: Vec<u8>,
    bearer: Option<&str>,
) -> anyhow::Result<()> {
    let base = target.trim_end_matches('/');
    let mut request = client
        .put(format!("{base}/v2/{name}/manifests/{reference}"))
        .header(header::CONTENT_TYPE, OCI_MANIFEST_MEDIA_TYPE)
        .body(manifest_body);
    if let Some(token) = bearer {
        request = request.bearer_auth(token);
    }
    let response = request.send().await?;
    if !response.status().is_success() {
        anyhow::bail!("mirror manifest put failed with {}", response.status());
    }
    Ok(())
}

async fn handle_post(state: &RegistryState, segments: Vec<&str>, headers: HeaderMap) -> Response {
    let repo = split_upload_start(&segments);
    if let Some(resp) = authorize_write(&state.auth, &headers, repo.as_deref()) {
        return resp;
    }

    match split_upload_start(&segments) {
        Some(name) => match state.storage.start_upload(&name).await {
            Ok(upload_id) => upload_status_response(StatusCode::ACCEPTED, &name, &upload_id, 0),
            Err(err) => storage_error_response(err),
        },
        None => v2_error(StatusCode::NOT_FOUND, "NAME_UNKNOWN", "name unknown"),
    }
}

async fn handle_patch(
    state: &RegistryState,
    segments: Vec<&str>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let repo = split_upload_session(&segments).map(|(name, _)| name);
    if let Some(resp) = authorize_write(&state.auth, &headers, repo.as_deref()) {
        return resp;
    }

    match split_upload_session(&segments) {
        Some((name, upload_id)) => {
            match state.storage.append_upload(&name, &upload_id, &body).await {
                Ok(len) => upload_status_response(StatusCode::ACCEPTED, &name, &upload_id, len),
                Err(StorageError::NotFound) => v2_error(
                    StatusCode::NOT_FOUND,
                    "BLOB_UPLOAD_UNKNOWN",
                    "blob upload unknown",
                ),
                Err(err) => storage_error_response(err),
            }
        }
        None => v2_error(StatusCode::NOT_FOUND, "NAME_UNKNOWN", "name unknown"),
    }
}

async fn handle_put(
    state: &RegistryState,
    segments: Vec<&str>,
    headers: HeaderMap,
    query: HashMap<String, String>,
    body: Bytes,
) -> Response {
    let mut repo = split_resource(&segments, "manifests").map(|(name, _)| name);
    if repo.is_none() {
        repo = split_upload_session(&segments).map(|(name, _)| name);
    }
    if let Some(resp) = authorize_write(&state.auth, &headers, repo.as_deref()) {
        return resp;
    }

    if let Some((name, reference)) = split_resource(&segments, "manifests") {
        let manifest = match validate_manifest_blobs(state.storage.clone(), &name, &body).await {
            Ok(manifest) => manifest,
            Err(ManifestValidationError::InvalidManifest) => {
                return v2_error(
                    StatusCode::BAD_REQUEST,
                    "MANIFEST_INVALID",
                    "manifest invalid",
                );
            }
            Err(ManifestValidationError::MissingBlob) => {
                return v2_error(
                    StatusCode::BAD_REQUEST,
                    "MANIFEST_BLOB_UNKNOWN",
                    "manifest references unknown blob",
                );
            }
            Err(ManifestValidationError::Storage(err)) => {
                return storage_error_response(err);
            }
        };
        if state.policy.requires_signature(&name) && !manifest_has_signature(&manifest) {
            return v2_error(
                StatusCode::FORBIDDEN,
                "MANIFEST_UNTRUSTED",
                "repository requires signed manifests",
            );
        }

        let digest = sha256_digest(&body);
        return match state
            .storage
            .put_manifest(
                &name,
                &reference,
                &digest,
                OCI_MANIFEST_MEDIA_TYPE,
                body.to_vec(),
            )
            .await
        {
            Ok(()) => {
                let signed = manifest_has_signature(&manifest);
                upsert_discovery_entry(state, &name, &reference, &digest, signed, "local").await;
                if !state.mirror_targets.is_empty() {
                    let state_for_mirror = state.clone();
                    let name_for_mirror = name.clone();
                    let reference_for_mirror = reference.clone();
                    let manifest_for_mirror = manifest;
                    let body_for_mirror = body.to_vec();
                    tokio::spawn(async move {
                        replicate_manifest_to_mirrors(
                            state_for_mirror,
                            name_for_mirror,
                            reference_for_mirror,
                            manifest_for_mirror,
                            body_for_mirror,
                        )
                        .await;
                    });
                }
                let mut headers = api_headers();
                insert_header(&mut headers, "Docker-Content-Digest", &digest);
                insert_header(
                    &mut headers,
                    header::LOCATION.as_str(),
                    &format!("/v2/{name}/manifests/{reference}"),
                );
                (StatusCode::CREATED, headers, Body::empty()).into_response()
            }
            Err(err) => storage_error_response(err),
        };
    }

    if let Some((name, upload_id)) = split_upload_session(&segments) {
        let Some(digest) = query.get("digest") else {
            return v2_error(StatusCode::BAD_REQUEST, "DIGEST_INVALID", "digest required");
        };

        return match state
            .storage
            .complete_upload(&name, &upload_id, digest, &body)
            .await
        {
            Ok(size) => {
                let mut headers = api_headers();
                insert_header(&mut headers, "Docker-Content-Digest", digest);
                insert_header(
                    &mut headers,
                    header::LOCATION.as_str(),
                    &format!("/v2/{name}/blobs/{digest}"),
                );
                insert_header(
                    &mut headers,
                    header::CONTENT_LENGTH.as_str(),
                    &size.to_string(),
                );
                (StatusCode::CREATED, headers, Body::empty()).into_response()
            }
            Err(StorageError::InvalidDigest) => {
                v2_error(StatusCode::BAD_REQUEST, "DIGEST_INVALID", "digest invalid")
            }
            Err(StorageError::NotFound) => v2_error(
                StatusCode::NOT_FOUND,
                "BLOB_UPLOAD_UNKNOWN",
                "blob upload unknown",
            ),
            Err(err) => storage_error_response(err),
        };
    }

    v2_error(StatusCode::NOT_FOUND, "NAME_UNKNOWN", "name unknown")
}

fn split_resource(segments: &[&str], marker: &str) -> Option<(String, String)> {
    let marker_idx = segments.iter().position(|segment| *segment == marker)?;
    if marker_idx == 0 || marker_idx + 1 != segments.len() - 1 {
        return None;
    }

    let name = segments[..marker_idx].join("/");
    let reference = segments[marker_idx + 1].to_string();
    if name.is_empty() || reference.is_empty() {
        return None;
    }

    Some((name, reference))
}

fn split_upload_start(segments: &[&str]) -> Option<String> {
    if segments.len() < 3 {
        return None;
    }
    let marker_idx = segments.iter().position(|segment| *segment == "blobs")?;
    if marker_idx == 0 || marker_idx + 1 >= segments.len() {
        return None;
    }
    if segments[marker_idx + 1] != "uploads" || marker_idx + 2 != segments.len() {
        return None;
    }
    Some(segments[..marker_idx].join("/"))
}

fn split_upload_session(segments: &[&str]) -> Option<(String, String)> {
    if segments.len() < 4 {
        return None;
    }
    let marker_idx = segments.iter().position(|segment| *segment == "blobs")?;
    if marker_idx == 0 || marker_idx + 2 >= segments.len() {
        return None;
    }
    if segments[marker_idx + 1] != "uploads" || marker_idx + 3 != segments.len() {
        return None;
    }
    let name = segments[..marker_idx].join("/");
    let upload_id = segments[marker_idx + 2].to_string();
    if name.is_empty() || upload_id.is_empty() {
        return None;
    }
    Some((name, upload_id))
}

fn split_tags_list(segments: &[&str]) -> Option<String> {
    if segments.len() < 3 {
        return None;
    }
    let marker_idx = segments.iter().position(|segment| *segment == "tags")?;
    if marker_idx == 0 || marker_idx + 1 >= segments.len() {
        return None;
    }
    if segments[marker_idx + 1] != "list" || marker_idx + 2 != segments.len() {
        return None;
    }
    let name = segments[..marker_idx].join("/");
    if name.is_empty() {
        return None;
    }
    Some(name)
}

fn repository_from_segments(segments: &[&str]) -> Option<String> {
    if let Some(name) = split_tags_list(segments) {
        return Some(name);
    }
    if let Some((name, _)) = split_resource(segments, "manifests") {
        return Some(name);
    }
    if let Some((name, _)) = split_resource(segments, "blobs") {
        return Some(name);
    }
    if let Some((name, _)) = split_upload_session(segments) {
        return Some(name);
    }
    split_upload_start(segments)
}

fn upload_status_response(status: StatusCode, name: &str, upload_id: &str, len: usize) -> Response {
    let mut headers = api_headers();
    insert_header(
        &mut headers,
        header::LOCATION.as_str(),
        &format!("/v2/{name}/blobs/uploads/{upload_id}"),
    );
    insert_header(&mut headers, "Docker-Upload-UUID", upload_id);

    let end = len.saturating_sub(1);
    insert_header(&mut headers, "Range", &format!("0-{end}"));
    (status, headers, Body::empty()).into_response()
}

fn storage_error_response(err: StorageError) -> Response {
    tracing::error!(error = %err, "storage operation failed");
    if let StorageError::QuotaExceeded { limit, current } = &err {
        return v2_error(
            StatusCode::INSUFFICIENT_STORAGE,
            "QUOTA_EXCEEDED",
            &format!(
                "storage quota exceeded: limit {} bytes, used {} bytes",
                limit, current
            ),
        );
    }
    if let StorageError::Io(message) = &err {
        if message.contains("No space left on device") || message.contains("os error 28") {
            return v2_error(
                StatusCode::INSUFFICIENT_STORAGE,
                "INSUFFICIENT_STORAGE",
                "registry storage is out of disk space",
            );
        }
    }
    v2_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "UNKNOWN",
        &format!("storage error: {err}"),
    )
}

enum ManifestValidationError {
    InvalidManifest,
    MissingBlob,
    Storage(StorageError),
}

async fn validate_manifest_blobs(
    storage: DynStorage,
    name: &str,
    payload: &[u8],
) -> Result<ManifestEnvelope, ManifestValidationError> {
    let manifest: ManifestEnvelope =
        serde_json::from_slice(payload).map_err(|_| ManifestValidationError::InvalidManifest)?;

    let mut digests = Vec::new();
    if let Some(config) = &manifest.config {
        digests.push(config.digest.clone());
    }
    for layer in &manifest.layers {
        digests.push(layer.digest.clone());
    }

    for digest in digests {
        let exists = storage
            .get_blob(name, &digest)
            .await
            .map_err(ManifestValidationError::Storage)?
            .is_some();
        if !exists {
            return Err(ManifestValidationError::MissingBlob);
        }
    }

    Ok(manifest)
}

fn manifest_has_signature(manifest: &ManifestEnvelope) -> bool {
    manifest.annotations.contains_key(SIG_KEY_SIGNATURE)
}

fn api_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        "Docker-Distribution-API-Version",
        HeaderValue::from_static(OCI_API_VERSION),
    );
    headers
}

fn insert_header(headers: &mut HeaderMap, key: &str, value: &str) {
    if let (Ok(name), Ok(value)) = (
        header::HeaderName::from_bytes(key.as_bytes()),
        HeaderValue::from_str(value),
    ) {
        headers.insert(name, value);
    }
}

fn v2_error(status: StatusCode, code: &str, message: &str) -> Response {
    let body = format!(
        "{{\"errors\":[{{\"code\":\"{}\",\"message\":\"{}\"}}]}}",
        code, message
    );
    let mut headers = api_headers();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    (status, headers, body).into_response()
}

fn unauthorized_response() -> Response {
    let mut response = v2_error(
        StatusCode::UNAUTHORIZED,
        "UNAUTHORIZED",
        "authentication required",
    );
    response.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer realm=\"microvm-registry\""),
    );
    response
}

#[derive(Debug, Deserialize, Clone)]
struct JwtClaims {
    scope: Option<String>,
    scp: Option<String>,
    aud: Option<serde_json::Value>,
}

fn authorize_jwt(auth: &AuthConfig, token: &str, repository: Option<&str>, action: &str) -> bool {
    let Some(secret) = auth.jwt_hs256_secret.as_deref() else {
        return false;
    };
    let mut validation = Validation::new(Algorithm::HS256);
    validation.validate_exp = true;
    validation.validate_aud = false;
    if let Some(issuer) = auth.jwt_issuer.as_deref() {
        validation.set_issuer(&[issuer]);
    }
    let decoding_key = DecodingKey::from_secret(secret.as_bytes());
    let data = match decode::<JwtClaims>(token, &decoding_key, &validation) {
        Ok(data) => data,
        Err(_) => return false,
    };
    let claims = data.claims;

    if let Some(expected_aud) = auth.jwt_audience.as_deref() {
        let audience_matches = match claims.aud {
            Some(serde_json::Value::String(s)) => s == expected_aud,
            Some(serde_json::Value::Array(values)) => {
                values.iter().any(|v| v.as_str() == Some(expected_aud))
            }
            _ => false,
        };
        if !audience_matches {
            return false;
        }
    }

    let scope_text = claims.scope.or(claims.scp).unwrap_or_default();
    let scopes = scope_text
        .split_whitespace()
        .map(str::to_string)
        .collect::<Vec<_>>();
    if scopes.iter().any(|s| s == &format!("registry:{action}")) {
        return true;
    }
    if let Some(repository) = repository {
        if scopes
            .iter()
            .any(|s| s.starts_with("repo:") && s.ends_with(&format!(":{action}")))
        {
            for scope in scopes {
                if let Some(rest) = scope.strip_prefix("repo:") {
                    if let Some((prefix, scoped_action)) = rest.rsplit_once(':') {
                        if scoped_action == action && repository.starts_with(prefix) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

fn authorize_write(
    auth: &AuthConfig,
    headers: &HeaderMap,
    repository: Option<&str>,
) -> Option<Response> {
    if auth.write_bearer_token.is_none()
        && auth.scoped_write_tokens.is_empty()
        && auth.jwt_hs256_secret.is_none()
    {
        return None;
    }
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));

    let Some(token) = bearer else {
        return Some(unauthorized_response());
    };
    if let Some(expected_token) = auth.write_bearer_token.as_ref() {
        if token == expected_token {
            return None;
        }
    }
    if authorize_jwt(auth, token, repository, "write") {
        return None;
    }
    if let Some(repository) = repository {
        if let Some(prefixes) = auth.scoped_write_tokens.get(token) {
            if prefixes.iter().any(|p| repository.starts_with(p)) {
                return None;
            }
        }
    }
    Some(unauthorized_response())
}

fn authorize_read(
    auth: &AuthConfig,
    headers: &HeaderMap,
    repository: Option<&str>,
) -> Option<Response> {
    if auth.read_bearer_token.is_none()
        && auth.scoped_read_tokens.is_empty()
        && auth.jwt_hs256_secret.is_none()
    {
        return None;
    }
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));

    let Some(token) = bearer else {
        return Some(unauthorized_response());
    };
    if let Some(expected_token) = auth.read_bearer_token.as_ref() {
        if token == expected_token {
            return None;
        }
    }
    if authorize_jwt(auth, token, repository, "read") {
        return None;
    }
    if let Some(repository) = repository {
        if let Some(prefixes) = auth.scoped_read_tokens.get(token) {
            if prefixes.iter().any(|p| repository.starts_with(p)) {
                return None;
            }
        }
    }
    Some(unauthorized_response())
}

fn extract_name_reference(path: &str) -> (Option<String>, Option<String>) {
    let segments: Vec<&str> = path.split('/').collect();
    if let Some(idx) = segments.iter().position(|s| *s == "manifests") {
        if idx > 0 && idx + 1 < segments.len() {
            let name = segments[..idx].join("/");
            return (Some(name), Some(segments[idx + 1].to_string()));
        }
    }
    (None, None)
}

async fn finalize_response(
    state: RegistryState,
    request_id: String,
    mut response: Response,
    action: &str,
    name: Option<String>,
    reference: Option<String>,
    message: &str,
) -> Response {
    if let Ok(value) = HeaderValue::from_str(&request_id) {
        response
            .headers_mut()
            .insert(header::HeaderName::from_static("x-request-id"), value);
    }
    let event = RegistryEvent {
        ts_epoch_ms: SystemTime::UNIX_EPOCH
            .elapsed()
            .map(|d| d.as_millis())
            .unwrap_or_default(),
        request_id,
        action: action.to_string(),
        name,
        reference,
        status: response.status().as_u16(),
        message: message.to_string(),
    };
    tracing::info!(
        action = event.action,
        request_id = event.request_id,
        status = event.status,
        name = event.name,
        reference = event.reference,
        message = event.message
    );
    let mut events = state.events.write().await;
    events.push(event.clone());
    if events.len() > 5000 {
        let drop_count = events.len() - 5000;
        events.drain(0..drop_count);
    }
    drop(events);

    let mut metrics = state.metrics.write().await;
    metrics.total_requests = metrics.total_requests.saturating_add(1);
    *metrics
        .status_counts
        .entry(response.status().as_u16())
        .or_insert(0) += 1;
    *metrics.action_counts.entry(action.to_string()).or_insert(0) += 1;
    drop(metrics);

    if let Some(path) = state.audit_log_path.as_ref() {
        if let Some(parent) = path.parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        if let Ok(line) = serde_json::to_string(&event) {
            use tokio::io::AsyncWriteExt;
            if let Ok(mut file) = tokio::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .await
            {
                let _ = file.write_all(line.as_bytes()).await;
                let _ = file.write_all(b"\n").await;
            }
        }
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use jsonwebtoken::{encode, EncodingKey, Header};
    use microvm_storage::sha256_digest;
    use tower::ServiceExt;

    #[tokio::test]
    async fn health_returns_ok() {
        let app = build_app();
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn upload_and_manifest_roundtrip() {
        let app = build_app();
        let name = "demo";
        let layer_digest = sha256_digest(b"hello");
        let cfg_digest = sha256_digest(
            b"{\"schemaVersion\":1,\"mediaType\":\"application/vnd.microvm.manifest.v1+json\",\"name\":\"demo\",\"version\":\"latest\",\"arch\":\"x86_64\",\"hypervisor\":\"qemu\",\"kernel\":{\"mediaType\":\"application/vnd.microvm.kernel.v1+elf\",\"digest\":\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"size\":1},\"rootfs\":{\"mediaType\":\"application/vnd.microvm.rootfs.v1+img\",\"digest\":\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"size\":1}}",
        );

        let start = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/v2/{name}/blobs/uploads/"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let location = start
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        let complete_cfg = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("{location}?digest={cfg_digest}"))
                    .body(Body::from("{\"schemaVersion\":1,\"mediaType\":\"application/vnd.microvm.manifest.v1+json\",\"name\":\"demo\",\"version\":\"latest\",\"arch\":\"x86_64\",\"hypervisor\":\"qemu\",\"kernel\":{\"mediaType\":\"application/vnd.microvm.kernel.v1+elf\",\"digest\":\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"size\":1},\"rootfs\":{\"mediaType\":\"application/vnd.microvm.rootfs.v1+img\",\"digest\":\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"size\":1}}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(complete_cfg.status(), StatusCode::CREATED);

        let start_layer = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/v2/{name}/blobs/uploads/"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let location_layer = start_layer
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        let complete_layer = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("{location_layer}?digest={layer_digest}"))
                    .body(Body::from("hello"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(complete_layer.status(), StatusCode::CREATED);

        let manifest_payload = format!(
            "{{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\"config\":{{\"mediaType\":\"application/vnd.microvm.manifest.v1+json\",\"digest\":\"{cfg_digest}\",\"size\":431}},\"layers\":[{{\"mediaType\":\"application/octet-stream\",\"digest\":\"{layer_digest}\",\"size\":5}}]}}"
        );
        let put_manifest = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/v2/{name}/manifests/latest"))
                    .body(Body::from(manifest_payload))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_manifest.status(), StatusCode::CREATED);

        let v1 = app
            .oneshot(
                Request::builder()
                    .uri("/v1/images/demo/latest")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(v1.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn write_requires_auth_when_configured() {
        let app = build_app_with_state(RegistryState::with_storage_and_auth(
            Arc::new(InMemoryStorage::new()),
            AuthConfig::write_bearer("secret"),
        ));

        let unauthorized = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v2/org/private/blobs/uploads/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn scoped_token_allows_only_matching_prefix() {
        let mut scoped = HashMap::new();
        scoped.insert("tok-a".to_string(), vec!["org/a/".to_string()]);
        let app = build_app_with_state(RegistryState::with_storage_and_auth(
            Arc::new(InMemoryStorage::new()),
            AuthConfig::none().with_scoped_tokens(scoped),
        ));

        let denied = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v2/org/b/app/blobs/uploads/")
                    .header(header::AUTHORIZATION, "Bearer tok-a")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);

        let allowed = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v2/org/a/app/blobs/uploads/")
                    .header(header::AUTHORIZATION, "Bearer tok-a")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(allowed.status(), StatusCode::ACCEPTED);
    }

    #[tokio::test]
    async fn read_requires_auth_when_configured() {
        let app = build_app_with_state(RegistryState::with_storage_and_auth(
            Arc::new(InMemoryStorage::new()),
            AuthConfig::none().with_read_bearer(Some("read-secret".to_string())),
        ));

        let unauthorized = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/images/demo/latest")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn operational_endpoints_require_read_auth_when_configured() {
        let app = build_app_with_state(RegistryState::with_storage_and_auth(
            Arc::new(InMemoryStorage::new()),
            AuthConfig::none().with_read_bearer(Some("read-secret".to_string())),
        ));

        let metrics = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(metrics.status(), StatusCode::UNAUTHORIZED);

        let discovery = app
            .oneshot(
                Request::builder()
                    .uri("/v1/discovery/images")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(discovery.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn mirror_followup_url_rejects_cross_origin() {
        let base = Url::parse("https://registry.example.com").unwrap();
        let err = mirror_followup_url(&base, "https://attacker.invalid/upload").unwrap_err();
        assert!(err.to_string().contains("host mismatch"));

        let same_origin = mirror_followup_url(
            &base,
            "https://registry.example.com/v2/demo/blobs/uploads/abc",
        )
        .unwrap();
        assert!(same_origin.starts_with("https://registry.example.com/"));
    }

    #[tokio::test]
    async fn signature_policy_rejects_unsigned_manifest() {
        let app = build_app_with_state(RegistryState::with_storage_auth_and_policy(
            Arc::new(InMemoryStorage::new()),
            AuthConfig::none(),
            RegistryPolicyConfig {
                default_require_signature: false,
                repositories: vec![RepositoryPolicy {
                    name: "org/secure".to_string(),
                    require_signature: true,
                }],
            },
        ));
        let digest = sha256_digest(b"payload");

        let start = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v2/org/secure/blobs/uploads/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let location = start
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        let complete = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("{location}?digest={digest}"))
                    .body(Body::from("payload"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(complete.status(), StatusCode::CREATED);

        let payload = format!(
            "{{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\"layers\":[{{\"digest\":\"{digest}\"}}]}}"
        );
        let put = app
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/v2/org/secure/manifests/latest")
                    .body(Body::from(payload))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put.status(), StatusCode::FORBIDDEN);
        let body = put.into_body().collect().await.unwrap().to_bytes();
        assert!(std::str::from_utf8(&body)
            .unwrap()
            .contains("MANIFEST_UNTRUSTED"));
    }

    #[tokio::test]
    async fn v1_logs_returns_entries_for_reference() {
        let app = build_app();

        let _ = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v2/demo/blobs/uploads/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        let logs = app
            .oneshot(
                Request::builder()
                    .uri("/v1/images/demo/latest/logs")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(logs.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn metrics_endpoint_reports_requests() {
        let app = build_app();
        let _ = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let metrics = app
            .oneshot(
                Request::builder()
                    .uri("/v1/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(metrics.status(), StatusCode::OK);
        let body = metrics.into_body().collect().await.unwrap().to_bytes();
        assert!(std::str::from_utf8(&body)
            .unwrap()
            .contains("total_requests"));
    }

    #[tokio::test]
    async fn discovery_lists_uploaded_images() {
        let app = build_app();
        let name = "org/discovery";
        let layer_digest = sha256_digest(b"hello");

        let start_layer = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/v2/{name}/blobs/uploads/"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let location_layer = start_layer
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        let complete_layer = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("{location_layer}?digest={layer_digest}"))
                    .body(Body::from("hello"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(complete_layer.status(), StatusCode::CREATED);

        let manifest_payload = format!(
            "{{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\"layers\":[{{\"mediaType\":\"application/octet-stream\",\"digest\":\"{layer_digest}\",\"size\":5}}]}}"
        );
        let put_manifest = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/v2/{name}/manifests/latest"))
                    .body(Body::from(manifest_payload))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_manifest.status(), StatusCode::CREATED);

        let discovery = app
            .oneshot(
                Request::builder()
                    .uri("/v1/discovery/images")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(discovery.status(), StatusCode::OK);
        let body = discovery.into_body().collect().await.unwrap().to_bytes();
        let decoded = std::str::from_utf8(&body).unwrap();
        assert!(decoded.contains("org/discovery"));
    }

    #[tokio::test]
    async fn jwt_scope_allows_read_access() {
        let state = RegistryState::with_storage_and_auth(
            Arc::new(InMemoryStorage::new()),
            AuthConfig::none().with_jwt_hs256(
                Some("supersecret".to_string()),
                None,
                Some("microvm-registry".to_string()),
            ),
        );
        state
            .put_blob("jwt", "sha256:layer", b"hello".to_vec())
            .await;
        state
            .put_manifest(
                "jwt",
                "latest",
                "sha256:manifest",
                br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[{"mediaType":"application/octet-stream","digest":"sha256:layer","size":5}]}"#,
            )
            .await;
        let app = build_app_with_state(state);

        let token = encode(
            &Header::default(),
            &serde_json::json!({
                "scope": "registry:read",
                "aud": "microvm-registry",
                "exp": 4_102_444_800usize
            }),
            &EncodingKey::from_secret("supersecret".as_bytes()),
        )
        .unwrap();

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/v1/images/jwt/latest")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
}
