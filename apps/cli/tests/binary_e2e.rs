use std::{net::SocketAddr, process::Output, time::Duration};

use microvm_storage::sha256_digest;
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::time::{sleep, timeout};

#[tokio::test]
async fn binary_keygen_push_pull_roundtrip() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, microvm_registry::build_app())
            .await
            .unwrap();
    });
    sleep(Duration::from_millis(50)).await;

    let work = tempdir().unwrap();
    let sign_key = work.path().join("sign.key");
    let verify_key = work.path().join("verify.key");
    let image = work.path().join("disk.img");
    let microvm_manifest = work.path().join("microvm-manifest.json");
    let out_dir = work.path().join("out");

    let bytes = b"binary e2e payload";
    tokio::fs::write(&image, bytes).await.unwrap();
    let digest = sha256_digest(bytes);
    tokio::fs::write(
        &microvm_manifest,
        format!(
            "{{\"schemaVersion\":1,\"mediaType\":\"application/vnd.microvm.manifest.v1+json\",\"name\":\"org/bin\",\"version\":\"latest\",\"arch\":\"x86_64\",\"hypervisor\":\"qemu\",\"kernel\":{{\"mediaType\":\"application/vnd.microvm.kernel.v1+elf\",\"digest\":\"{digest}\",\"size\":{},\"source\":\"vmlinuz\"}},\"rootfs\":{{\"mediaType\":\"application/vnd.microvm.rootfs.v1+img\",\"digest\":\"{digest}\",\"size\":{},\"source\":\"disk.img\"}}}}",
            bytes.len(),
            bytes.len()
        ),
    )
    .await
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_vmctl");
    let registry = format!("http://{addr}");

    let keygen = run_cli(
        bin,
        &[
            "keygen",
            "--sign-key",
            sign_key.to_str().unwrap(),
            "--verify-key",
            verify_key.to_str().unwrap(),
        ],
    )
    .await;
    assert!(
        keygen.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&keygen.stderr)
    );

    let push = run_cli(
        bin,
        &[
            "push",
            "--registry",
            &registry,
            "--name",
            "org/bin",
            "--reference",
            "latest",
            "--file",
            image.to_str().unwrap(),
            "--microvm-manifest",
            microvm_manifest.to_str().unwrap(),
            "--sign-key",
            sign_key.to_str().unwrap(),
        ],
    )
    .await;
    assert!(
        push.status.success(),
        "push failed: {}",
        String::from_utf8_lossy(&push.stderr)
    );

    let pull = run_cli(
        bin,
        &[
            "pull",
            "--registry",
            &registry,
            "--name",
            "org/bin",
            "--reference",
            "latest",
            "--out-dir",
            out_dir.to_str().unwrap(),
            "--verify-key",
            verify_key.to_str().unwrap(),
        ],
    )
    .await;
    assert!(
        pull.status.success(),
        "pull failed: {}",
        String::from_utf8_lossy(&pull.stderr)
    );

    let payload_path = if out_dir.join("disk.img").exists() {
        out_dir.join("disk.img")
    } else {
        out_dir.join("rootfs.img")
    };
    let payload = tokio::fs::read(payload_path).await.unwrap();
    assert_eq!(payload, b"binary e2e payload");

    server.abort();
}

async fn run_cli(bin: &str, args: &[&str]) -> Output {
    timeout(
        Duration::from_secs(20),
        Command::new(bin).args(args).output(),
    )
    .await
    .expect("cli command timed out")
    .expect("failed to execute cli")
}
