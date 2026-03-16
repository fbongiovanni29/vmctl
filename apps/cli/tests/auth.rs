use std::{net::SocketAddr, sync::Arc};

use microvm_registry::{build_app_with_state, AuthConfig, RegistryState};
use microvm_storage::{sha256_digest, InMemoryStorage};
use tempfile::tempdir;
use tokio::net::TcpListener;
use vmctl::{list_tags, pull_image, push_image, ListTagsOptions, PullOptions, PushOptions};

#[tokio::test]
async fn push_requires_auth_token_when_registry_protects_writes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let app = build_app_with_state(RegistryState::with_storage_and_auth(
        Arc::new(InMemoryStorage::new()),
        AuthConfig::write_bearer("topsecret"),
    ));
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let work = tempdir().unwrap();
    let image = work.path().join("disk.img");
    let bytes = b"auth payload";
    tokio::fs::write(&image, bytes).await.unwrap();
    let microvm_manifest = work.path().join("microvm-manifest.json");
    let digest = sha256_digest(bytes);
    tokio::fs::write(
        &microvm_manifest,
        format!(
            "{{\"schemaVersion\":1,\"mediaType\":\"application/vnd.microvm.manifest.v1+json\",\"name\":\"org/private\",\"version\":\"latest\",\"arch\":\"x86_64\",\"hypervisor\":\"qemu\",\"kernel\":{{\"mediaType\":\"application/vnd.microvm.kernel.v1+elf\",\"digest\":\"{digest}\",\"size\":{},\"source\":\"vmlinuz\"}},\"rootfs\":{{\"mediaType\":\"application/vnd.microvm.rootfs.v1+img\",\"digest\":\"{digest}\",\"size\":{},\"source\":\"disk.img\"}}}}",
            bytes.len(),
            bytes.len()
        ),
    )
    .await
    .unwrap();
    let registry = format!("http://{addr}");

    let no_token = push_image(PushOptions {
        registry: registry.clone(),
        name: "org/private".to_string(),
        reference: "latest".to_string(),
        file: image.clone(),
        microvm_manifest: microvm_manifest.clone(),
        sign_key: None,
        auth_token: None,
    })
    .await
    .unwrap_err();
    assert!(no_token.to_string().contains("expected 202 Accepted"));

    let with_token = push_image(PushOptions {
        registry,
        name: "org/private".to_string(),
        reference: "latest".to_string(),
        file: image,
        microvm_manifest,
        sign_key: None,
        auth_token: Some("topsecret".to_string()),
    })
    .await;
    assert!(with_token.is_ok());

    server.abort();
}

#[tokio::test]
async fn pull_requires_auth_token_when_registry_protects_reads() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let app = build_app_with_state(RegistryState::with_storage_and_auth(
        Arc::new(InMemoryStorage::new()),
        AuthConfig::read_bearer("readsecret"),
    ));
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let work = tempdir().unwrap();
    let image = work.path().join("disk.img");
    let bytes = b"read auth payload";
    tokio::fs::write(&image, bytes).await.unwrap();
    let microvm_manifest = work.path().join("microvm-manifest.json");
    let digest = sha256_digest(bytes);
    tokio::fs::write(
        &microvm_manifest,
        format!(
            "{{\"schemaVersion\":1,\"mediaType\":\"application/vnd.microvm.manifest.v1+json\",\"name\":\"org/read-private\",\"version\":\"latest\",\"arch\":\"x86_64\",\"hypervisor\":\"qemu\",\"kernel\":{{\"mediaType\":\"application/vnd.microvm.kernel.v1+elf\",\"digest\":\"{digest}\",\"size\":{},\"source\":\"vmlinuz\"}},\"rootfs\":{{\"mediaType\":\"application/vnd.microvm.rootfs.v1+img\",\"digest\":\"{digest}\",\"size\":{},\"source\":\"disk.img\"}}}}",
            bytes.len(),
            bytes.len()
        ),
    )
    .await
    .unwrap();
    let registry = format!("http://{addr}");

    push_image(PushOptions {
        registry: registry.clone(),
        name: "org/read-private".to_string(),
        reference: "latest".to_string(),
        file: image.clone(),
        microvm_manifest: microvm_manifest.clone(),
        sign_key: None,
        auth_token: None,
    })
    .await
    .unwrap();

    let out_dir = work.path().join("pulled-no-token");
    let no_token = pull_image(PullOptions {
        registry: registry.clone(),
        name: "org/read-private".to_string(),
        reference: "latest".to_string(),
        out_dir,
        verify_key: None,
        trust_policy: None,
        require_signature: false,
        allow_unsigned: true,
        auth_token: None,
    })
    .await
    .unwrap_err();
    assert!(no_token.to_string().contains("expected 200 OK"));

    let out_dir = work.path().join("pulled-with-token");
    let with_token = pull_image(PullOptions {
        registry,
        name: "org/read-private".to_string(),
        reference: "latest".to_string(),
        out_dir,
        verify_key: None,
        trust_policy: None,
        require_signature: false,
        allow_unsigned: true,
        auth_token: Some("readsecret".to_string()),
    })
    .await;
    assert!(with_token.is_ok());

    server.abort();
}

#[tokio::test]
async fn list_tags_requires_auth_token_when_registry_protects_reads() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let app = build_app_with_state(RegistryState::with_storage_and_auth(
        Arc::new(InMemoryStorage::new()),
        AuthConfig::read_bearer("readsecret"),
    ));
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let work = tempdir().unwrap();
    let image = work.path().join("disk.img");
    let bytes = b"read tags payload";
    tokio::fs::write(&image, bytes).await.unwrap();
    let microvm_manifest = work.path().join("microvm-manifest.json");
    let digest = sha256_digest(bytes);
    tokio::fs::write(
        &microvm_manifest,
        format!(
            "{{\"schemaVersion\":1,\"mediaType\":\"application/vnd.microvm.manifest.v1+json\",\"name\":\"org/read-tags\",\"version\":\"latest\",\"arch\":\"x86_64\",\"hypervisor\":\"qemu\",\"kernel\":{{\"mediaType\":\"application/vnd.microvm.kernel.v1+elf\",\"digest\":\"{digest}\",\"size\":{},\"source\":\"vmlinuz\"}},\"rootfs\":{{\"mediaType\":\"application/vnd.microvm.rootfs.v1+img\",\"digest\":\"{digest}\",\"size\":{},\"source\":\"disk.img\"}}}}",
            bytes.len(),
            bytes.len()
        ),
    )
    .await
    .unwrap();
    let registry = format!("http://{addr}");

    push_image(PushOptions {
        registry: registry.clone(),
        name: "org/read-tags".to_string(),
        reference: "latest".to_string(),
        file: image.clone(),
        microvm_manifest: microvm_manifest.clone(),
        sign_key: None,
        auth_token: None,
    })
    .await
    .unwrap();

    let no_token = list_tags(ListTagsOptions {
        registry: registry.clone(),
        name: "org/read-tags".to_string(),
        auth_token: None,
    })
    .await
    .unwrap_err();
    assert!(no_token.to_string().contains("expected 200 OK"));

    let with_token = list_tags(ListTagsOptions {
        registry,
        name: "org/read-tags".to_string(),
        auth_token: Some("readsecret".to_string()),
    })
    .await
    .unwrap();
    assert_eq!(with_token, vec!["latest".to_string()]);

    server.abort();
}
