#![cfg(unix)]

use std::{fs, path::Path, process::Command, thread, time::Duration};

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

fn make_executable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).unwrap();
}

#[test]
fn run_exec_ps_stop_rm_logs_lifecycle() {
    let dir = tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let kernel = dir.path().join("vmlinuz");
    let rootfs = dir.path().join("rootfs.img");
    fs::write(&kernel, b"kernel").unwrap();
    fs::write(&rootfs, b"rootfs").unwrap();

    let hypervisor = dir.path().join("fake-hypervisor.sh");
    fs::write(
        &hypervisor,
        r#"#!/usr/bin/env bash
echo "hypervisor-start $*"
trap 'echo "hypervisor-stop"; exit 0' TERM INT
while true; do
  sleep 1
done
"#,
    )
    .unwrap();
    make_executable(&hypervisor);

    let exec_capture = dir.path().join("exec-capture.log");
    let fake_ssh = dir.path().join("fake-ssh.sh");
    fs::write(
        &fake_ssh,
        format!(
            r#"#!/usr/bin/env bash
echo "ssh:$*" >> "{}"
exit 0
"#,
            exec_capture.display()
        ),
    )
    .unwrap();
    make_executable(&fake_ssh);

    let bin = env!("CARGO_BIN_EXE_vmctl");

    let (ok, out, err) = run_cli(
        bin,
        &state_dir,
        &[
            "run",
            "--instance",
            "testvm",
            "--kernel",
            kernel.to_str().unwrap(),
            "--rootfs",
            rootfs.to_str().unwrap(),
            "--hypervisor-bin",
            hypervisor.to_str().unwrap(),
            "--ssh-port",
            "2222",
            "--ssh-user",
            "root",
            "--detach",
            "--no-kvm",
        ],
    );
    assert!(ok, "run failed: stdout={out} stderr={err}");
    assert!(out.contains("instance id: testvm"));

    thread::sleep(Duration::from_millis(250));

    let (ok, out, err) = run_cli(bin, &state_dir, &["ps"]);
    assert!(ok, "ps failed: stdout={out} stderr={err}");
    assert!(out.contains("testvm"));
    assert!(out.contains("running"));

    let (ok, out, err) = run_cli(
        bin,
        &state_dir,
        &[
            "exec",
            "--instance",
            "testvm",
            "--exec-bin",
            fake_ssh.to_str().unwrap(),
            "echo",
            "hello",
        ],
    );
    assert!(ok, "exec failed: stdout={out} stderr={err}");
    let captured = fs::read_to_string(exec_capture).unwrap();
    assert!(captured.contains("echo hello"));

    let (ok, out, err) = run_cli(bin, &state_dir, &["logs", "--instance", "testvm"]);
    assert!(ok, "logs failed: stdout={out} stderr={err}");
    assert!(out.contains("hypervisor-start"));

    let (ok, out, err) = run_cli(bin, &state_dir, &["stop", "--instance", "testvm"]);
    assert!(ok, "stop failed: stdout={out} stderr={err}");

    let (ok, out, err) = run_cli(bin, &state_dir, &["rm", "--instance", "testvm"]);
    assert!(ok, "rm failed: stdout={out} stderr={err}");

    let (ok, out, err) = run_cli(bin, &state_dir, &["ps"]);
    assert!(ok, "ps after rm failed: stdout={out} stderr={err}");
    assert!(out.contains("no instances"));
}
