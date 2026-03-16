use std::path::Path;

use anyhow::{anyhow, Result};

use super::LaunchPlan;
use crate::runtime::{
    create_cloud_init_seed, qmp_socket_path, resolve_ssh_public_key, state_root, PortMapping,
    RunOptions,
};

pub fn build_launch(options: &RunOptions, log_path: &Path) -> Result<LaunchPlan> {
    let binary = super::resolve_binary(
        super::HypervisorBackend::Qemu,
        options.hypervisor_bin.as_deref(),
    )?;

    let mut args = vec![
        "-display".to_string(),
        "none".to_string(),
        "-monitor".to_string(),
        "none".to_string(),
        "-serial".to_string(),
        format!("file:{}", log_path.display()),
        "-drive".to_string(),
        format!("file={},format=raw,if=virtio", options.rootfs.display()),
        "-m".to_string(),
        options.memory_mib.to_string(),
        "-smp".to_string(),
        options.cpus.to_string(),
    ];
    if !options.no_kvm {
        args.push("-enable-kvm".to_string());
    }

    let qmp_path = qmp_socket_path(&options.instance)?;
    args.push("-qmp".to_string());
    args.push(format!("unix:{},server,nowait", qmp_path.display()));

    if let Some(kernel) = options.kernel.as_ref() {
        args.push("-kernel".to_string());
        args.push(kernel.to_string_lossy().to_string());

        let mut boot_args = vec![
            "console=ttyS0".to_string(),
            "root=/dev/vda".to_string(),
            "rw".to_string(),
        ];
        boot_args.extend(options.boot_args.clone());
        args.push("-append".to_string());
        args.push(boot_args.join(" "));
    } else {
        args.push("-boot".to_string());
        args.push("c".to_string());
    }

    let mut mappings = options.port_mappings.clone();
    if let Some(port) = options.ssh_port {
        mappings.push(PortMapping {
            host: port,
            guest: 22,
        });
    }
    if !mappings.is_empty() {
        let mut netdev = "user,id=net0".to_string();
        for m in mappings {
            netdev.push_str(&format!(",hostfwd=tcp::{}-:{}", m.host, m.guest));
        }
        args.push("-netdev".to_string());
        args.push(netdev);
        args.push("-device".to_string());
        args.push("virtio-net-pci,netdev=net0".to_string());
    }

    for (idx, mount) in options.mounts.iter().enumerate() {
        let tag = format!("mnt{idx}");
        let mut spec = format!(
            "local,path={},mount_tag={tag},security_model=none",
            mount.host_path.display()
        );
        if mount.readonly {
            spec.push_str(",readonly=on");
        }
        args.push("-virtfs".to_string());
        args.push(spec);
    }
    if !options.secret_files.is_empty() {
        let secret_dir = state_root()?.join("secrets").join(&options.instance);
        args.push("-virtfs".to_string());
        args.push(format!(
            "local,path={},mount_tag=secrets,security_model=none,readonly=on",
            secret_dir.display()
        ));
    }

    if let Some(user_data) = options.cloud_init_user_data.as_ref() {
        let meta_data = options
            .cloud_init_meta_data
            .as_ref()
            .ok_or_else(|| anyhow!("--cloud-init-meta-data is required when user-data is set"))?;
        let ssh_pub_key = resolve_ssh_public_key(options)?;
        let seed = create_cloud_init_seed(user_data, meta_data, ssh_pub_key.as_deref())?;
        args.push("-drive".to_string());
        args.push(format!("file={},format=raw,if=virtio", seed.display()));
    }

    args.extend(options.extra_args.clone());

    Ok(LaunchPlan {
        binary,
        args,
        pre_launch_files: Vec::new(),
        mgmt_socket: Some(qmp_path),
    })
}

/// Send a QMP command to QEMU over its Unix socket.
#[cfg(unix)]
async fn qmp_execute(socket_path: &Path, execute: &str) -> Result<()> {
    use anyhow::Context;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let stream = tokio::net::UnixStream::connect(socket_path)
        .await
        .with_context(|| format!("failed to connect to QMP socket {}", socket_path.display()))?;

    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();

    // Read QMP greeting
    lines
        .next_line()
        .await?
        .ok_or_else(|| anyhow!("QMP socket closed before greeting"))?;

    // Negotiate capabilities
    writer
        .write_all(b"{\"execute\":\"qmp_capabilities\"}\n")
        .await?;
    lines
        .next_line()
        .await?
        .ok_or_else(|| anyhow!("QMP socket closed after qmp_capabilities"))?;

    // Send the actual command
    let cmd = format!("{{\"execute\":\"{execute}\"}}\n");
    writer.write_all(cmd.as_bytes()).await?;
    lines
        .next_line()
        .await?
        .ok_or_else(|| anyhow!("QMP socket closed after {execute}"))?;

    Ok(())
}

/// Attempt graceful QEMU shutdown via QMP.
/// - Non-force: sends `system_powerdown` (ACPI power button).
/// - Force (or powerdown timed out in caller): sends `quit` (immediate exit).
pub async fn graceful_stop(mgmt_socket: Option<&Path>, force: bool) -> Result<bool> {
    #[cfg(unix)]
    {
        let Some(qmp_path) = mgmt_socket else {
            return Ok(false);
        };
        if !qmp_path.exists() {
            return Ok(false);
        }

        let cmd = if force { "quit" } else { "system_powerdown" };
        if qmp_execute(qmp_path, cmd).await.is_ok() {
            return Ok(true);
        }
        Ok(false)
    }

    #[cfg(not(unix))]
    {
        let _ = (mgmt_socket, force);
        Ok(false)
    }
}
