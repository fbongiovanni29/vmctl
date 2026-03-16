#![cfg(unix)]

use std::{fs, path::Path, process::Command};

use tempfile::tempdir;

fn run_cli(bin: &str, state_dir: &Path, args: &[&str]) -> (bool, String, String) {
    let output = Command::new(bin)
        .env("MICROVM_STATE_DIR", state_dir)
        .args(args)
        .output()
        .expect("failed to run vmctl");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

#[test]
fn smoke_commands_cover_main_branches() {
    let dir = tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let bin = env!("CARGO_BIN_EXE_vmctl");

    let (ok, out, err) = run_cli(
        bin,
        &state_dir,
        &["registry", "doctor", "--timeout-secs", "1"],
    );
    assert!(ok, "registry doctor failed: stdout={out} stderr={err}");
    assert!(out.contains("registry doctor:"));

    let (ok, out, err) = run_cli(bin, &state_dir, &["events"]);
    assert!(ok, "events failed: stdout={out} stderr={err}");
    assert!(out.is_empty());

    let (ok, out, err) = run_cli(bin, &state_dir, &["du"]);
    assert!(ok, "du failed: stdout={out} stderr={err}");
    assert!(out.contains("total_bytes"));

    let (ok, out, err) = run_cli(bin, &state_dir, &["images-ls"]);
    assert!(ok, "images ls failed: stdout={out} stderr={err}");
    assert!(out.contains("no local images"));

    let (ok, out, err) = run_cli(bin, &state_dir, &["images-du"]);
    assert!(ok, "images du failed: stdout={out} stderr={err}");
    assert_eq!(out.trim(), "0");

    let missing_rootfs = dir.path().join("missing.img");
    let (ok, out, err) = run_cli(
        bin,
        &state_dir,
        &[
            "run",
            "--instance",
            "smoke-vm",
            "--rootfs",
            missing_rootfs.to_str().unwrap(),
            "--detach",
        ],
    );
    assert!(!ok, "run unexpectedly succeeded: stdout={out} stderr={err}");
    assert!(err.contains("rootfs not found"));

    let (ok, out, err) = run_cli(
        bin,
        &state_dir,
        &["build", "--template", "does-not-exist.pkr.hcl"],
    );
    assert!(
        !ok,
        "build unexpectedly succeeded: stdout={out} stderr={err}"
    );
    assert!(err.contains("packer template not found"));

    let compose_file = dir.path().join("compose.toml");
    fs::write(
        &compose_file,
        r#"
[services.web]
instance = "web-vm"
rootfs = "artifacts/web.img"
"#,
    )
    .unwrap();

    let (ok, out, err) = run_cli(
        bin,
        &state_dir,
        &["compose", "ps", "--file", compose_file.to_str().unwrap()],
    );
    assert!(ok, "compose ps failed: stdout={out} stderr={err}");
    assert!(out.contains("web\tweb-vm\tnot-found"));
}
