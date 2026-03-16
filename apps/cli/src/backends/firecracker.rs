//! Firecracker hypervisor backend (Linux only).
//!
//! Firecracker is a purpose-built microVM hypervisor from AWS designed for
//! sub-second boot times and minimal attack surface. It powers AWS Lambda
//! and Fargate.
//!
//! Key differences from QEMU:
//! - Config is a JSON file, not CLI args
//! - Management via HTTP API over a Unix socket
//! - Always requires direct kernel boot (no BIOS/UEFI)
//! - Uses virtio-mmio (not PCI)
//! - No cloud-init ISO support — bake config into the image
//! - No 9p/virtfs mount support
//! - Port forwarding requires a tap device (not user-mode networking)
//!
//! NOTE: This backend has not been tested on macOS because Firecracker only
//! runs on Linux with KVM. It will compile on all platforms but return an
//! error at runtime on non-Linux systems.

use std::path::Path;

use anyhow::{bail, Result};
use serde::Serialize;

use super::LaunchPlan;
use crate::runtime::{state_root, RunOptions};

/// Firecracker VM configuration (JSON format).
#[derive(Serialize)]
struct FirecrackerConfig {
    #[serde(rename = "boot-source")]
    boot_source: BootSource,
    drives: Vec<Drive>,
    #[serde(rename = "machine-config")]
    machine_config: MachineConfig,
    #[serde(rename = "network-interfaces", skip_serializing_if = "Vec::is_empty")]
    network_interfaces: Vec<NetworkInterface>,
}

#[derive(Serialize)]
struct BootSource {
    kernel_image_path: String,
    boot_args: String,
}

#[derive(Serialize)]
struct Drive {
    drive_id: String,
    path_on_host: String,
    is_root_device: bool,
    is_read_only: bool,
}

#[derive(Serialize)]
struct MachineConfig {
    vcpu_count: u8,
    mem_size_mib: u32,
}

#[derive(Serialize)]
struct NetworkInterface {
    iface_id: String,
    host_dev_name: String,
}

pub fn build_launch(options: &RunOptions, _log_path: &Path) -> Result<LaunchPlan> {
    #[cfg(not(target_os = "linux"))]
    bail!("firecracker backend requires Linux with KVM");

    // Firecracker requires a kernel image — no disk boot.
    let kernel = options.kernel.as_ref().ok_or_else(|| {
        anyhow::anyhow!("firecracker requires --kernel (no BIOS/disk boot support)")
    })?;

    // Validate unsupported features early with clear errors.
    if !options.mounts.is_empty() {
        bail!("firecracker does not support --mount (no 9p/virtfs); bake files into the image instead");
    }
    if options.cloud_init_user_data.is_some() {
        bail!("firecracker does not support --cloud-init-user-data; bake provisioning into the image at build time");
    }
    if !options.secret_files.is_empty() {
        bail!(
            "firecracker does not support --secret-file; bake secrets into the image or use MMDS"
        );
    }

    let binary = super::resolve_binary(
        super::HypervisorBackend::Firecracker,
        options.hypervisor_bin.as_deref(),
    )?;

    let api_socket = state_root()?
        .join("firecracker")
        .join(format!("{}.sock", options.instance));

    let mut boot_args = vec![
        "console=ttyS0".to_string(),
        "reboot=k".to_string(),
        "panic=1".to_string(),
        "pci=off".to_string(),
    ];
    boot_args.extend(options.boot_args.clone());

    let mut network_interfaces = Vec::new();

    // Firecracker needs a tap device for networking. If the user specified
    // port mappings or SSH, they need to set up a tap device and iptables
    // rules externally. We check for the MICROVM_FC_TAP_DEVICE env var.
    if options.ssh_port.is_some() || !options.port_mappings.is_empty() {
        let tap_device = std::env::var("MICROVM_FC_TAP_DEVICE").unwrap_or_default();
        if tap_device.is_empty() {
            bail!(
                "firecracker requires a tap device for networking; \
                 set MICROVM_FC_TAP_DEVICE=<tap-name> and configure iptables for port forwarding \
                 (see docs for setup)"
            );
        }
        network_interfaces.push(NetworkInterface {
            iface_id: "eth0".to_string(),
            host_dev_name: tap_device,
        });
        // Add IP config to kernel boot args so the guest gets an address
        boot_args.push("ip=172.16.0.2::172.16.0.1:255.255.255.0::eth0:off".to_string());
    }

    let config = FirecrackerConfig {
        boot_source: BootSource {
            kernel_image_path: kernel.to_string_lossy().to_string(),
            boot_args: boot_args.join(" "),
        },
        drives: vec![Drive {
            drive_id: "rootfs".to_string(),
            path_on_host: options.rootfs.to_string_lossy().to_string(),
            is_root_device: true,
            is_read_only: false,
        }],
        machine_config: MachineConfig {
            vcpu_count: options.cpus,
            mem_size_mib: options.memory_mib,
        },
        network_interfaces,
    };

    let config_json = serde_json::to_vec_pretty(&config)?;
    let config_path = state_root()?
        .join("firecracker")
        .join(format!("{}-config.json", options.instance));

    let args = vec![
        "--api-sock".to_string(),
        api_socket.to_string_lossy().to_string(),
        "--config-file".to_string(),
        config_path.to_string_lossy().to_string(),
    ];

    Ok(LaunchPlan {
        binary,
        args,
        pre_launch_files: vec![(config_path, config_json)],
        mgmt_socket: Some(api_socket),
    })
}

/// Stop Firecracker via its API socket.
///
/// Sends `SendCtrlAltDel` action which triggers a graceful guest reboot,
/// and since Firecracker runs with `reboot=k panic=1` boot args, the
/// guest will halt instead of rebooting.
pub async fn graceful_stop(mgmt_socket: Option<&Path>) -> Result<bool> {
    #[cfg(unix)]
    {
        let Some(socket_path) = mgmt_socket else {
            return Ok(false);
        };
        if !socket_path.exists() {
            return Ok(false);
        }

        // Firecracker API is HTTP over Unix socket.
        // We send a raw HTTP request to avoid needing a Unix-socket HTTP client.
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let body = r#"{"action_type":"SendCtrlAltDel"}"#;
        let request = format!(
            "PUT /actions HTTP/1.1\r\n\
             Host: localhost\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             \r\n\
             {}",
            body.len(),
            body
        );

        match tokio::net::UnixStream::connect(socket_path).await {
            Ok(mut stream) => {
                let _ = stream.write_all(request.as_bytes()).await;
                let mut buf = vec![0u8; 512];
                let _ = stream.read(&mut buf).await;
                Ok(true)
            }
            Err(_) => Ok(false),
        }
    }

    #[cfg(not(unix))]
    {
        let _ = mgmt_socket;
        Ok(false)
    }
}
