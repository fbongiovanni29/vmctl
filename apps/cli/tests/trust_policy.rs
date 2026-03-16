use std::net::SocketAddr;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::SigningKey;
use microvm_storage::sha256_digest;
use tempfile::tempdir;
use tokio::net::TcpListener;
use vmctl::{pull_image, push_image, PullOptions, PushOptions};

#[tokio::test]
async fn trust_policy_accepts_any_matching_trusted_key() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, microvm_registry::build_app())
            .await
            .unwrap();
    });

    let work = tempdir().unwrap();
    let image = work.path().join("disk.img");
    let sign_key = work.path().join("publisher.key");
    let bytes = b"policy payload";
    tokio::fs::write(&image, bytes).await.unwrap();
    let microvm_manifest = write_manifest(work.path(), "org/policy", "latest", bytes).await;

    let publisher = SigningKey::from_bytes(&[9u8; 32]);
    tokio::fs::write(&sign_key, STANDARD.encode(publisher.to_bytes()))
        .await
        .unwrap();

    let registry = format!("http://{addr}");
    push_image(PushOptions {
        registry: registry.clone(),
        name: "org/policy".to_string(),
        reference: "latest".to_string(),
        file: image,
        microvm_manifest,
        sign_key: Some(sign_key),
        auth_token: None,
    })
    .await
    .unwrap();

    let policy = work.path().join("trusted_keys.toml");
    let wrong = SigningKey::from_bytes(&[3u8; 32]).verifying_key();
    let correct = publisher.verifying_key();
    let contents = format!(
        "require_signature = true\n\n[[trusted_keys]]\nname = \"wrong\"\npublic_key = \"{}\"\n\n[[trusted_keys]]\nname = \"publisher\"\npublic_key = \"{}\"\n",
        STANDARD.encode(wrong.to_bytes()),
        STANDARD.encode(correct.to_bytes())
    );
    tokio::fs::write(&policy, contents).await.unwrap();

    let out_dir = work.path().join("pulled");
    let pulled = pull_image(PullOptions {
        registry,
        name: "org/policy".to_string(),
        reference: "latest".to_string(),
        out_dir,
        verify_key: None,
        trust_policy: Some(policy),
        require_signature: true,
        allow_unsigned: false,
        auth_token: None,
    })
    .await
    .unwrap();
    assert_eq!(pulled.len(), 1);
    server.abort();
}

#[tokio::test]
async fn trust_policy_can_reject_unsigned_manifest() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, microvm_registry::build_app())
            .await
            .unwrap();
    });

    let work = tempdir().unwrap();
    let image = work.path().join("unsigned.img");
    let bytes = b"unsigned payload";
    tokio::fs::write(&image, bytes).await.unwrap();
    let microvm_manifest = write_manifest(work.path(), "org/unsigned", "latest", bytes).await;

    let registry = format!("http://{addr}");
    push_image(PushOptions {
        registry: registry.clone(),
        name: "org/unsigned".to_string(),
        reference: "latest".to_string(),
        file: image,
        microvm_manifest,
        sign_key: None,
        auth_token: None,
    })
    .await
    .unwrap();

    let policy = work.path().join("trusted_keys.toml");
    tokio::fs::write(
        &policy,
        "require_signature = true\n[[trusted_keys]]\nname = \"any\"\npublic_key = \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"\n",
    )
    .await
    .unwrap();

    let out_dir = work.path().join("pulled");
    let err = pull_image(PullOptions {
        registry,
        name: "org/unsigned".to_string(),
        reference: "latest".to_string(),
        out_dir,
        verify_key: None,
        trust_policy: Some(policy),
        require_signature: true,
        allow_unsigned: false,
        auth_token: None,
    })
    .await
    .unwrap_err();

    assert!(err
        .to_string()
        .contains("requires signatures but manifest is unsigned"));
    server.abort();
}

#[tokio::test]
async fn pull_with_require_signature_rejects_unsigned_manifest() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, microvm_registry::build_app())
            .await
            .unwrap();
    });

    let work = tempdir().unwrap();
    let image = work.path().join("unsigned.img");
    let bytes = b"unsigned direct policy";
    tokio::fs::write(&image, bytes).await.unwrap();
    let microvm_manifest =
        write_manifest(work.path(), "org/unsigned-direct", "latest", bytes).await;

    let registry = format!("http://{addr}");
    push_image(PushOptions {
        registry: registry.clone(),
        name: "org/unsigned-direct".to_string(),
        reference: "latest".to_string(),
        file: image,
        microvm_manifest,
        sign_key: None,
        auth_token: None,
    })
    .await
    .unwrap();

    let out_dir = work.path().join("pulled");
    let err = pull_image(PullOptions {
        registry,
        name: "org/unsigned-direct".to_string(),
        reference: "latest".to_string(),
        out_dir,
        verify_key: None,
        trust_policy: None,
        require_signature: true,
        allow_unsigned: false,
        auth_token: None,
    })
    .await
    .unwrap_err();
    assert!(err.to_string().contains("signature required"));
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
        "{{\"schemaVersion\":1,\"mediaType\":\"application/vnd.microvm.manifest.v1+json\",\"name\":\"{name}\",\"version\":\"{version}\",\"arch\":\"x86_64\",\"hypervisor\":\"qemu\",\"kernel\":{{\"mediaType\":\"application/vnd.microvm.kernel.v1+elf\",\"digest\":\"{digest}\",\"size\":{},\"source\":\"vmlinuz\"}},\"rootfs\":{{\"mediaType\":\"application/vnd.microvm.rootfs.v1+img\",\"digest\":\"{digest}\",\"size\":{},\"source\":\"disk.img\"}}}}",
        bytes.len(),
        bytes.len()
    );
    tokio::fs::write(&path, payload).await.unwrap();
    path
}
