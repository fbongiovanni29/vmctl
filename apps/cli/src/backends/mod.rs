use std::path::{Path, PathBuf};

use anyhow::Result;
use serde::{Deserialize, Serialize};

mod firecracker;
mod qemu;
mod vfkit;

/// Which hypervisor backend to use for a VM instance.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum HypervisorBackend {
    #[default]
    Qemu,
    Firecracker,
    #[clap(name = "vfkit")]
    Vfkit,
}

impl std::fmt::Display for HypervisorBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Qemu => write!(f, "qemu"),
            Self::Firecracker => write!(f, "firecracker"),
            Self::Vfkit => write!(f, "vfkit"),
        }
    }
}

/// Everything needed to launch a VM process.
#[derive(Debug)]
pub struct LaunchPlan {
    pub binary: PathBuf,
    pub args: Vec<String>,
    /// Files to write before spawning (e.g. Firecracker config JSON).
    pub pre_launch_files: Vec<(PathBuf, Vec<u8>)>,
    /// Management socket path for graceful shutdown.
    pub mgmt_socket: Option<PathBuf>,
}

/// Build the launch command for the given backend.
pub fn build_launch(
    backend: HypervisorBackend,
    options: &crate::runtime::RunOptions,
    log_path: &Path,
) -> Result<LaunchPlan> {
    match backend {
        HypervisorBackend::Qemu => qemu::build_launch(options, log_path),
        HypervisorBackend::Firecracker => firecracker::build_launch(options, log_path),
        HypervisorBackend::Vfkit => vfkit::build_launch(options, log_path),
    }
}

/// Attempt a graceful stop via the backend's management protocol.
/// Returns `true` if the command was sent successfully.
pub async fn graceful_stop(
    backend: HypervisorBackend,
    mgmt_socket: Option<&Path>,
    force: bool,
) -> Result<bool> {
    match backend {
        HypervisorBackend::Qemu => qemu::graceful_stop(mgmt_socket, force).await,
        HypervisorBackend::Firecracker => firecracker::graceful_stop(mgmt_socket).await,
        HypervisorBackend::Vfkit => vfkit::graceful_stop(mgmt_socket).await,
    }
}

/// Resolve the hypervisor binary for the given backend.
pub fn resolve_binary(backend: HypervisorBackend, custom: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = custom {
        if path.exists() {
            return Ok(path.to_path_buf());
        }
        anyhow::bail!(
            "specified hypervisor binary does not exist: {}",
            path.display()
        );
    }

    let name = match backend {
        HypervisorBackend::Qemu => "qemu-system-x86_64",
        HypervisorBackend::Firecracker => "firecracker",
        HypervisorBackend::Vfkit => "vfkit",
    };

    crate::runtime::find_in_path(name)
        .ok_or_else(|| anyhow::anyhow!("{name} not found in PATH; pass --hypervisor-bin <path>"))
}
