use std::net::SocketAddr;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::SigningKey;
use microvm_storage::sha256_digest;
use tempfile::tempdir;
use tokio::net::TcpListener;
use vmctl::{list_tags, pull_image, push_image, ListTagsOptions, PullOptions, PushOptions};

#[tokio::test]
async fn push_then_pull_roundtrip() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        axum::serve(listener, microvm_registry::build_app())
            .await
            .unwrap();
    });

    let work_dir = tempdir().unwrap();
    let input_path = work_dir.path().join("disk.img");
    let bytes = b"microvm image payload";
    tokio::fs::write(&input_path, bytes).await.unwrap();
    let microvm_manifest = write_manifest(work_dir.path(), "org/app", "latest", bytes).await;

    let registry = format!("http://{addr}");
    let push_result = push_image(PushOptions {
        registry: registry.clone(),
        name: "org/app".to_string(),
        reference: "latest".to_string(),
        file: input_path,
        microvm_manifest,
        sign_key: None,
        auth_token: None,
    })
    .await;
    assert!(push_result.is_ok());

    let out_dir = work_dir.path().join("out");
    let files = pull_image(PullOptions {
        registry,
        name: "org/app".to_string(),
        reference: "latest".to_string(),
        out_dir,
        verify_key: None,
        trust_policy: None,
        require_signature: false,
        allow_unsigned: true,
        auth_token: None,
    })
    .await
    .unwrap();

    assert_eq!(files.len(), 1);
    let pulled_bytes = tokio::fs::read(&files[0]).await.unwrap();
    assert_eq!(pulled_bytes, b"microvm image payload");

    server.abort();
}

#[tokio::test]
async fn signed_push_then_verified_pull_roundtrip() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        axum::serve(listener, microvm_registry::build_app())
            .await
            .unwrap();
    });

    let work_dir = tempdir().unwrap();
    let input_path = work_dir.path().join("disk.img");
    let bytes = b"signed microvm payload";
    tokio::fs::write(&input_path, bytes).await.unwrap();
    let microvm_manifest = write_manifest(work_dir.path(), "org/signed", "v1", bytes).await;

    let signing_key = SigningKey::from_bytes(&[7u8; 32]);
    let sign_key_path = work_dir.path().join("sign.key");
    let verify_key_path = work_dir.path().join("verify.key");
    tokio::fs::write(&sign_key_path, STANDARD.encode(signing_key.to_bytes()))
        .await
        .unwrap();
    tokio::fs::write(
        &verify_key_path,
        STANDARD.encode(signing_key.verifying_key().to_bytes()),
    )
    .await
    .unwrap();

    let registry = format!("http://{addr}");
    let push_result = push_image(PushOptions {
        registry: registry.clone(),
        name: "org/signed".to_string(),
        reference: "v1".to_string(),
        file: input_path,
        microvm_manifest,
        sign_key: Some(sign_key_path),
        auth_token: None,
    })
    .await;
    assert!(push_result.is_ok());

    let out_dir = work_dir.path().join("out-verified");
    let files = pull_image(PullOptions {
        registry,
        name: "org/signed".to_string(),
        reference: "v1".to_string(),
        out_dir,
        verify_key: Some(verify_key_path),
        trust_policy: None,
        require_signature: true,
        allow_unsigned: false,
        auth_token: None,
    })
    .await
    .unwrap();

    assert_eq!(files.len(), 1);
    let pulled_bytes = tokio::fs::read(&files[0]).await.unwrap();
    assert_eq!(pulled_bytes, b"signed microvm payload");

    server.abort();
}

#[tokio::test]
async fn list_tags_returns_uploaded_references() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        axum::serve(listener, microvm_registry::build_app())
            .await
            .unwrap();
    });

    let work_dir = tempdir().unwrap();
    let input_path = work_dir.path().join("disk.img");
    let bytes = b"microvm payload";
    tokio::fs::write(&input_path, bytes).await.unwrap();

    let registry = format!("http://{addr}");
    for reference in ["v1", "latest"] {
        push_image(PushOptions {
            registry: registry.clone(),
            name: "org/tagged".to_string(),
            reference: reference.to_string(),
            file: input_path.clone(),
            microvm_manifest: write_manifest(work_dir.path(), "org/tagged", reference, bytes).await,
            sign_key: None,
            auth_token: None,
        })
        .await
        .unwrap();
    }

    let tags = list_tags(ListTagsOptions {
        registry,
        name: "org/tagged".to_string(),
        auth_token: None,
    })
    .await
    .unwrap();
    assert_eq!(tags, vec!["latest".to_string(), "v1".to_string()]);

    server.abort();
}

async fn write_manifest(
    dir: &std::path::Path,
    name: &str,
    version: &str,
    bytes: &[u8],
) -> std::path::PathBuf {
    let digest = sha256_digest(bytes);
    let path = dir.join(format!("{}.microvm-manifest.json", version));
    let payload = format!(
        "{{\"schemaVersion\":1,\"mediaType\":\"application/vnd.microvm.manifest.v1+json\",\"name\":\"{name}\",\"version\":\"{version}\",\"arch\":\"x86_64\",\"hypervisor\":\"qemu\",\"kernel\":{{\"mediaType\":\"application/vnd.microvm.kernel.v1+elf\",\"digest\":\"{digest}\",\"size\":{},\"source\":\"vmlinuz\"}},\"rootfs\":{{\"mediaType\":\"application/vnd.microvm.rootfs.v1+img\",\"digest\":\"{digest}\",\"size\":{},\"source\":\"disk.img\"}},\"boot_args\":[\"console=ttyS0\"]}}",
        bytes.len(),
        bytes.len()
    );
    tokio::fs::write(&path, payload).await.unwrap();
    path
}
