//! Apple Virtualization.framework backend via vfkit.
//!
//! vfkit is a CLI wrapper around Apple's Virtualization.framework, providing
//! hardware-accelerated VMs on macOS with near-native performance. It is
//! maintained by the CRC/Podman team.
//!
//! Key characteristics:
//! - macOS only (requires macOS 13+)
//! - Uses Hypervisor.framework (Apple Silicon) or Virtualization.framework
//! - Supports virtio-blk, virtio-net (NAT), virtio-fs, virtio-serial
//! - Management via REST API over TCP
//! - Fast boot, low overhead
//!
//! NOTE: This backend was built without access to macOS hardware and has NOT
//! been tested. It targets the vfkit CLI interface documented at
//! https://github.com/crc-org/vfkit — if you encounter issues, please file
//! a bug with the command line vfkit received and the error output.

use std::path::Path;

use anyhow::{bail, Result};

use super::LaunchPlan;
use crate::runtime::RunOptions;

pub fn build_launch(_options: &RunOptions, _log_path: &Path) -> Result<LaunchPlan> {
    #[cfg(not(target_os = "macos"))]
    bail!(
        "vfkit backend requires macOS with Apple Virtualization.framework; \
         use --backend qemu or --backend firecracker on Linux"
    );

    #[cfg(target_os = "macos")]
    {
        build_launch_macos(_options, _log_path)
    }
}

#[cfg(target_os = "macos")]
fn build_launch_macos(options: &RunOptions, _log_path: &Path) -> Result<LaunchPlan> {
    use std::path::PathBuf;

    use crate::runtime::{create_cloud_init_seed, resolve_ssh_public_key, state_root, PortMapping};

    /// Default port for the vfkit REST management API.
    const MGMT_PORT_BASE: u16 = 19400;

    // 9p is not supported by vfkit; it uses virtio-fs instead.
    // We map mounts to virtio-fs shares.
    // Secret mounts also use virtio-fs.

    let binary = super::resolve_binary(
        super::HypervisorBackend::Vfkit,
        options.hypervisor_bin.as_deref(),
    )?;

    let mut args = vec![
        "--cpus".to_string(),
        options.cpus.to_string(),
        "--memory".to_string(),
        options.memory_mib.to_string(),
    ];

    // Bootloader — vfkit supports direct Linux boot or UEFI.
    if let Some(kernel) = options.kernel.as_ref() {
        let mut cmdline = vec![
            "console=hvc0".to_string(),
            "root=/dev/vda".to_string(),
            "rw".to_string(),
        ];
        cmdline.extend(options.boot_args.clone());
        args.push("--bootloader".to_string());
        args.push(format!(
            "linux,kernel={},cmdline={}",
            kernel.display(),
            cmdline.join(" ")
        ));
    } else {
        // UEFI boot from disk
        args.push("--bootloader".to_string());
        args.push("efi,variable-store=efi-variable-store,create".to_string());
    }

    // Root disk
    args.push("--device".to_string());
    args.push(format!("virtio-blk,path={}", options.rootfs.display()));

    // Networking — vfkit does NAT automatically
    let mut mappings = options.port_mappings.clone();
    if let Some(port) = options.ssh_port {
        mappings.push(PortMapping {
            host: port,
            guest: 22,
        });
    }
    if mappings.is_empty() {
        args.push("--device".to_string());
        args.push("virtio-net,nat".to_string());
    } else {
        // vfkit supports port forwarding via the NAT device
        let mut net_spec = "virtio-net,nat".to_string();
        for m in &mappings {
            net_spec.push_str(&format!(",hostForward=tcp::{}-:{}", m.host, m.guest));
        }
        args.push("--device".to_string());
        args.push(net_spec);
    }

    // Host mounts via virtio-fs (vfkit's equivalent of 9p)
    for (idx, mount) in options.mounts.iter().enumerate() {
        let tag = format!("mnt{idx}");
        let mut spec = format!(
            "virtio-fs,sharedDir={},mountTag={}",
            mount.host_path.display(),
            tag
        );
        if mount.readonly {
            spec.push_str(",readOnly");
        }
        args.push("--device".to_string());
        args.push(spec);
    }

    // Secrets via virtio-fs
    if !options.secret_files.is_empty() {
        let secret_dir = state_root()?.join("secrets").join(&options.instance);
        args.push("--device".to_string());
        args.push(format!(
            "virtio-fs,sharedDir={},mountTag=secrets,readOnly",
            secret_dir.display()
        ));
    }

    // Cloud-init seed ISO as extra disk
    if let Some(user_data) = options.cloud_init_user_data.as_ref() {
        let meta_data = options.cloud_init_meta_data.as_ref().ok_or_else(|| {
            anyhow::anyhow!("--cloud-init-meta-data is required when user-data is set")
        })?;
        let ssh_pub_key = resolve_ssh_public_key(options)?;
        let seed = create_cloud_init_seed(user_data, meta_data, ssh_pub_key.as_deref())?;
        args.push("--device".to_string());
        args.push(format!("virtio-blk,path={}", seed.display()));
    }

    // Serial console (goes to log file via stdio redirection in runtime.rs)
    args.push("--device".to_string());
    args.push("virtio-serial,stdio".to_string());

    // REST management API for graceful stop
    // Use a per-instance port to avoid conflicts
    let mgmt_port = MGMT_PORT_BASE + (hash_instance_name(&options.instance) % 1000);
    let mgmt_uri = format!("tcp://127.0.0.1:{mgmt_port}");
    args.push("--restful-uri".to_string());
    args.push(mgmt_uri);

    // Store the management endpoint as a file so stop_instance can find it
    let mgmt_file = state_root()?
        .join("vfkit")
        .join(format!("{}.uri", options.instance));

    Ok(LaunchPlan {
        binary,
        args,
        pre_launch_files: vec![(
            mgmt_file.clone(),
            format!("http://127.0.0.1:{mgmt_port}").into_bytes(),
        )],
        mgmt_socket: Some(mgmt_file),
    })
}

#[cfg(target_os = "macos")]
fn hash_instance_name(name: &str) -> u16 {
    // Simple hash to distribute ports — not cryptographic, just avoids collisions
    let mut h: u16 = 0;
    for b in name.bytes() {
        h = h.wrapping_mul(31).wrapping_add(b as u16);
    }
    h
}

/// Stop vfkit via its REST management API.
pub async fn graceful_stop(mgmt_socket: Option<&Path>) -> Result<bool> {
    let Some(mgmt_file) = mgmt_socket else {
        return Ok(false);
    };

    // The mgmt_socket is actually a file containing the REST URI
    let uri = match tokio::fs::read_to_string(mgmt_file).await {
        Ok(uri) => uri.trim().to_string(),
        Err(_) => return Ok(false),
    };

    // Send stop request to vfkit REST API
    let client = reqwest::Client::new();
    let url = format!("{uri}/vm/state");
    match client
        .post(&url)
        .json(&serde_json::json!({"state": "Stop"}))
        .timeout(std::time::Duration::from_secs(5))
        .send()
        .await
    {
        Ok(_) => Ok(true),
        Err(_) => Ok(false),
    }
}
