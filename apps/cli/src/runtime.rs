use std::{
    fs::OpenOptions,
    path::{Path, PathBuf},
    process::{Command as StdCommand, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{anyhow, bail, Context, Result};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use tokio::process::Command as TokioCommand;

#[cfg(unix)]
use std::os::unix::process::CommandExt;

use crate::backends;
pub use crate::backends::HypervisorBackend;

#[derive(Debug, Clone)]
pub struct RunOptions {
    pub instance: String,
    pub backend: HypervisorBackend,
    pub kernel: Option<PathBuf>,
    pub rootfs: PathBuf,
    pub hypervisor_bin: Option<PathBuf>,
    pub memory_mib: u32,
    pub cpus: u8,
    pub ssh_port: Option<u16>,
    pub ssh_user: String,
    pub ssh_key: Option<PathBuf>,
    pub ssh_pub_key: Option<PathBuf>,
    pub boot_args: Vec<String>,
    pub extra_args: Vec<String>,
    pub port_mappings: Vec<PortMapping>,
    pub mounts: Vec<MountSpec>,
    pub cloud_init_user_data: Option<PathBuf>,
    pub cloud_init_meta_data: Option<PathBuf>,
    pub secret_files: Vec<SecretSpec>,
    pub wait_ssh: bool,
    pub wait_http: Vec<String>,
    pub wait_timeout_secs: u64,
    pub log_mode: RunLogMode,
    pub log_journal_unit: Option<String>,
    pub no_kvm: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortMapping {
    pub host: u16,
    pub guest: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MountSpec {
    pub host_path: PathBuf,
    pub guest_path: String,
    pub readonly: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretSpec {
    pub host_path: PathBuf,
    pub guest_name: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum RunLogMode {
    Console,
    Journal,
    Both,
}

#[derive(Debug, Clone)]
pub struct ExecOptions {
    pub instance: String,
    pub command: Vec<String>,
    pub exec_bin: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct StopOptions {
    pub instance: String,
    pub force: bool,
}

#[derive(Debug, Clone)]
pub struct RemoveOptions {
    pub instance: String,
    pub force: bool,
}

#[derive(Debug, Clone)]
pub struct LogsOptions {
    pub instance: String,
    pub lines: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstanceState {
    pub id: String,
    pub pid: u32,
    pub command: Vec<String>,
    pub created_at_epoch_ms: u128,
    pub status: InstanceStatus,
    pub work_dir: PathBuf,
    pub log_path: PathBuf,
    pub rootfs_path: PathBuf,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounts: Vec<MountSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<SecretSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<PortMapping>,
    pub ssh: Option<SshConfig>,
    #[serde(default)]
    pub backend: HypervisorBackend,
    /// Management socket/file for graceful shutdown (QMP socket, Firecracker API socket, or vfkit URI file).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mgmt_socket: Option<PathBuf>,
    /// Backward compat: old instances stored this as qmp_socket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qmp_socket: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InstanceStatus {
    Running,
    Stopped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshConfig {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub key_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InstanceSummary {
    pub id: String,
    pub pid: u32,
    pub running: bool,
    pub status: InstanceStatus,
    pub created_at_epoch_ms: u128,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuntimeEvent {
    pub ts_epoch_ms: u128,
    pub action: String,
    pub instance: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PruneSummary {
    pub removed_instances: usize,
    pub removed_logs: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiskUsage {
    pub state_bytes: u64,
    pub log_bytes: u64,
    pub rootfs_bytes: u64,
    pub total_bytes: u64,
}

pub async fn run_instance(options: RunOptions) -> Result<InstanceState> {
    if let Some(kernel) = options.kernel.as_ref() {
        if !kernel.exists() {
            bail!("kernel not found: {}", kernel.display());
        }
    }
    if !options.rootfs.exists() {
        bail!("rootfs not found: {}", options.rootfs.display());
    }
    if options.cpus == 0 {
        bail!("cpus must be >= 1");
    }
    if options.memory_mib == 0 {
        bail!("memory_mib must be >= 1");
    }
    for mount in &options.mounts {
        if !mount.host_path.exists() {
            bail!("mount source does not exist: {}", mount.host_path.display());
        }
    }
    for secret in &options.secret_files {
        if !secret.host_path.exists() {
            bail!(
                "secret source does not exist: {}",
                secret.host_path.display()
            );
        }
    }

    let id = options.instance.clone();
    let state_path = instance_state_path(&id)?;
    if state_path.exists() {
        bail!("instance already exists: {id}");
    }

    let log_path = instance_log_path(&id)?;
    let log_dir = log_path
        .parent()
        .ok_or_else(|| anyhow!("invalid log path"))?
        .to_path_buf();
    tokio::fs::create_dir_all(&log_dir)
        .await
        .with_context(|| format!("failed to create {}", log_dir.display()))?;

    let log_out = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .with_context(|| format!("failed to open {}", log_path.display()))?;
    let log_err = log_out
        .try_clone()
        .with_context(|| format!("failed to clone {}", log_path.display()))?;

    // Build backend-specific launch plan
    let plan = backends::build_launch(options.backend, &options, &log_path)?;

    // Write any pre-launch files (e.g. Firecracker config JSON, vfkit URI file)
    for (path, content) in &plan.pre_launch_files {
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
        tokio::fs::write(path, content)
            .await
            .with_context(|| format!("failed to write {}", path.display()))?;
    }

    // Ensure mgmt socket parent dir exists
    if let Some(ref sock) = plan.mgmt_socket {
        if let Some(parent) = sock.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
    }

    let mut child = StdCommand::new(&plan.binary);
    child
        .args(&plan.args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_out))
        .stderr(Stdio::from(log_err));
    #[cfg(unix)]
    // Detach from the invoking terminal session so VM keeps running after CLI exits.
    unsafe {
        child.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let spawned = child
        .spawn()
        .with_context(|| format!("failed to start {}", plan.binary.display()))?;
    let pid = spawned.id();
    drop(spawned);

    let secret_dir = prepare_secret_dir(&id, &options.secret_files)?;

    let state = InstanceState {
        id: id.clone(),
        pid,
        command: {
            let mut c = vec![plan.binary.to_string_lossy().to_string()];
            c.extend(plan.args);
            c
        },
        created_at_epoch_ms: epoch_ms_now()?,
        status: InstanceStatus::Running,
        work_dir: std::env::current_dir().context("failed to get cwd")?,
        log_path: log_path.clone(),
        rootfs_path: options.rootfs.clone(),
        mounts: options.mounts.clone(),
        secrets: options.secret_files.clone(),
        secret_dir,
        ports: options.port_mappings.clone(),
        ssh: options.ssh_port.map(|port| SshConfig {
            host: "127.0.0.1".to_string(),
            port,
            user: options.ssh_user.clone(),
            key_path: options.ssh_key.clone(),
        }),
        backend: options.backend,
        mgmt_socket: plan.mgmt_socket,
        qmp_socket: None,
    };
    save_instance_state(&state).await?;
    append_event(&RuntimeEvent {
        ts_epoch_ms: epoch_ms_now()?,
        action: "run".to_string(),
        instance: state.id.clone(),
        message: format!("pid={} rootfs={}", state.pid, state.rootfs_path.display()),
    })
    .await?;

    let timeout = Duration::from_secs(options.wait_timeout_secs.max(1));
    if options.wait_ssh {
        wait_for_ssh_ready(&state, timeout).await?;
        append_event(&RuntimeEvent {
            ts_epoch_ms: epoch_ms_now()?,
            action: "wait-ssh".to_string(),
            instance: state.id.clone(),
            message: "ready".to_string(),
        })
        .await?;
    }
    if !options.wait_http.is_empty() {
        wait_for_http_ready(&state, &options.wait_http, timeout).await?;
        append_event(&RuntimeEvent {
            ts_epoch_ms: epoch_ms_now()?,
            action: "wait-http".to_string(),
            instance: state.id.clone(),
            message: options.wait_http.join(","),
        })
        .await?;
    }
    Ok(state)
}

pub async fn exec_instance(options: ExecOptions) -> Result<()> {
    let state = load_instance_state(&options.instance).await?;
    if !is_process_running(state.pid) {
        bail!("instance is not running: {}", state.id);
    }
    let ssh = state
        .ssh
        .ok_or_else(|| anyhow!("instance has no ssh config; run with --ssh-port first"))?;

    let interactive = options.command.is_empty();

    let exec_bin = resolve_exec_bin(options.exec_bin.as_deref())?;
    let mut cmd = TokioCommand::new(exec_bin);
    cmd.arg("-o").arg("StrictHostKeyChecking=no");
    cmd.arg("-o").arg("UserKnownHostsFile=/dev/null");
    cmd.arg("-o").arg("ConnectTimeout=5");
    if interactive {
        cmd.arg("-t"); // allocate TTY for interactive session
    } else {
        cmd.arg("-o").arg("BatchMode=yes");
    }
    cmd.arg("-p").arg(ssh.port.to_string());
    if let Some(key) = ssh.key_path {
        cmd.arg("-i").arg(key);
    }
    cmd.arg(format!("{}@{}", ssh.user, ssh.host));
    if !options.command.is_empty() {
        cmd.arg("--");
        cmd.args(options.command);
    }

    if interactive {
        // Inherit stdio so the user gets a real interactive shell
        cmd.stdin(std::process::Stdio::inherit());
        cmd.stdout(std::process::Stdio::inherit());
        cmd.stderr(std::process::Stdio::inherit());
        let status = cmd
            .status()
            .await
            .context("failed to execute ssh command")?;
        let message = if status.success() {
            "ok".to_string()
        } else {
            format!("failed status={}", status)
        };
        append_event(&RuntimeEvent {
            ts_epoch_ms: epoch_ms_now()?,
            action: "exec".to_string(),
            instance: state.id,
            message,
        })
        .await?;
        if !status.success() {
            bail!("exec failed with status {}", status);
        }
    } else {
        let output = cmd
            .output()
            .await
            .context("failed to execute ssh command")?;
        if !output.stdout.is_empty() {
            print!("{}", String::from_utf8_lossy(&output.stdout));
        }
        if !output.stderr.is_empty() {
            eprint!("{}", String::from_utf8_lossy(&output.stderr));
        }
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let hint = if stderr.contains("Connection refused")
                || stderr.contains("Connection timed out")
                || stderr.contains("No route to host")
                || stderr.contains("banner exchange")
            {
                "; ssh is not ready yet (try `run --wait-ssh` or check `microvm logs`)"
            } else {
                ""
            };
            append_event(&RuntimeEvent {
                ts_epoch_ms: epoch_ms_now()?,
                action: "exec".to_string(),
                instance: state.id,
                message: format!("failed status={}{}", output.status, hint),
            })
            .await?;
            bail!("exec failed with status {}{}", output.status, hint);
        }
        append_event(&RuntimeEvent {
            ts_epoch_ms: epoch_ms_now()?,
            action: "exec".to_string(),
            instance: state.id,
            message: "ok".to_string(),
        })
        .await?;
    }
    Ok(())
}

pub async fn list_instances() -> Result<Vec<InstanceSummary>> {
    let mut out = Vec::new();
    let dir = instances_dir()?;
    if !dir.exists() {
        return Ok(out);
    }

    let mut rd = tokio::fs::read_dir(&dir)
        .await
        .with_context(|| format!("failed to read {}", dir.display()))?;
    while let Some(entry) = rd.next_entry().await.context("failed to read dir entry")? {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let raw = tokio::fs::read_to_string(&path)
            .await
            .with_context(|| format!("failed to read {}", path.display()))?;
        let state: InstanceState = serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse {}", path.display()))?;
        let running = is_process_running(state.pid);
        out.push(InstanceSummary {
            id: state.id,
            pid: state.pid,
            running,
            status: state.status,
            created_at_epoch_ms: state.created_at_epoch_ms,
        });
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(out)
}

pub async fn stop_instance(options: StopOptions) -> Result<()> {
    let mut state = load_instance_state(&options.instance).await?;

    if !is_process_running(state.pid) {
        state.status = InstanceStatus::Stopped;
        save_instance_state(&state).await?;
        return Ok(());
    }

    // Resolve management socket (new field or legacy qmp_socket for backward compat)
    let mgmt_socket = state.mgmt_socket.as_deref().or(state.qmp_socket.as_deref());

    // Try backend-specific graceful shutdown first
    if backends::graceful_stop(state.backend, mgmt_socket, options.force)
        .await
        .unwrap_or(false)
    {
        let timeout = if options.force { 3 } else { 10 };
        if wait_for_exit(state.pid, Duration::from_secs(timeout)).await {
            state.status = InstanceStatus::Stopped;
            save_instance_state(&state).await?;
            cleanup_mgmt_socket(&state).await;
            let method = if options.force { "force" } else { "graceful" };
            append_event(&RuntimeEvent {
                ts_epoch_ms: epoch_ms_now()?,
                action: "stop".to_string(),
                instance: state.id,
                message: format!("stopped ({} {})", state.backend, method),
            })
            .await?;
            return Ok(());
        }

        // Graceful didn't exit in time — try force via backend
        if !options.force
            && backends::graceful_stop(state.backend, mgmt_socket, true)
                .await
                .unwrap_or(false)
            && wait_for_exit(state.pid, Duration::from_secs(3)).await
        {
            state.status = InstanceStatus::Stopped;
            save_instance_state(&state).await?;
            cleanup_mgmt_socket(&state).await;
            append_event(&RuntimeEvent {
                ts_epoch_ms: epoch_ms_now()?,
                action: "stop".to_string(),
                instance: state.id,
                message: format!("stopped ({} force)", state.backend),
            })
            .await?;
            return Ok(());
        }
    }

    // Fallback to signals
    stop_pid(state.pid, false).await?;
    if wait_for_exit(state.pid, Duration::from_secs(3)).await {
        state.status = InstanceStatus::Stopped;
        save_instance_state(&state).await?;
        cleanup_mgmt_socket(&state).await;
        return Ok(());
    }

    if !options.force {
        bail!("instance did not stop in time, retry with --force");
    }

    stop_pid(state.pid, true).await?;
    if !wait_for_exit(state.pid, Duration::from_secs(3)).await {
        bail!("failed to stop process {}", state.pid);
    }

    state.status = InstanceStatus::Stopped;
    save_instance_state(&state).await?;
    cleanup_mgmt_socket(&state).await;
    append_event(&RuntimeEvent {
        ts_epoch_ms: epoch_ms_now()?,
        action: "stop".to_string(),
        instance: state.id,
        message: "stopped".to_string(),
    })
    .await?;
    Ok(())
}

async fn cleanup_mgmt_socket(state: &InstanceState) {
    for path in [state.mgmt_socket.as_ref(), state.qmp_socket.as_ref()]
        .into_iter()
        .flatten()
    {
        let _ = tokio::fs::remove_file(path).await;
    }
}

pub async fn remove_instance(options: RemoveOptions) -> Result<()> {
    let state = load_instance_state(&options.instance).await?;
    if is_process_running(state.pid) {
        if !options.force {
            bail!("instance is running; stop it first or use --force");
        }
        stop_instance(StopOptions {
            instance: options.instance.clone(),
            force: true,
        })
        .await?;
    }

    let state_path = instance_state_path(&options.instance)?;
    if state_path.exists() {
        tokio::fs::remove_file(&state_path)
            .await
            .with_context(|| format!("failed to remove {}", state_path.display()))?;
    }
    if state.log_path.exists() {
        tokio::fs::remove_file(&state.log_path)
            .await
            .with_context(|| format!("failed to remove {}", state.log_path.display()))?;
    }
    if let Some(secret_dir) = state.secret_dir.as_ref() {
        if secret_dir.exists() {
            tokio::fs::remove_dir_all(secret_dir)
                .await
                .with_context(|| format!("failed to remove {}", secret_dir.display()))?;
        }
    }
    append_event(&RuntimeEvent {
        ts_epoch_ms: epoch_ms_now()?,
        action: "rm".to_string(),
        instance: options.instance,
        message: "removed".to_string(),
    })
    .await?;
    Ok(())
}

pub async fn instance_logs(options: LogsOptions) -> Result<String> {
    let state = load_instance_state(&options.instance).await?;
    let raw = tokio::fs::read_to_string(&state.log_path)
        .await
        .with_context(|| format!("failed to read {}", state.log_path.display()))?;
    if let Some(lines) = options.lines {
        return Ok(tail_lines(&raw, lines));
    }
    Ok(raw)
}

pub(crate) fn state_root() -> Result<PathBuf> {
    if let Ok(path) = std::env::var("MICROVM_STATE_DIR") {
        return Ok(PathBuf::from(path));
    }
    let home = dirs::home_dir().ok_or_else(|| anyhow!("failed to resolve home directory"))?;
    Ok(home.join(".microvm"))
}

fn instances_dir() -> Result<PathBuf> {
    Ok(state_root()?.join("instances"))
}

fn logs_dir() -> Result<PathBuf> {
    Ok(state_root()?.join("logs"))
}

fn events_file() -> Result<PathBuf> {
    Ok(state_root()?.join("events.jsonl"))
}

fn instance_state_path(id: &str) -> Result<PathBuf> {
    Ok(instances_dir()?.join(format!("{id}.json")))
}

fn instance_log_path(id: &str) -> Result<PathBuf> {
    Ok(logs_dir()?.join(format!("{id}.log")))
}

pub(crate) fn qmp_socket_path(id: &str) -> Result<PathBuf> {
    Ok(state_root()?.join("qmp").join(format!("{id}.sock")))
}

async fn save_instance_state(state: &InstanceState) -> Result<()> {
    let instances = instances_dir()?;
    tokio::fs::create_dir_all(&instances)
        .await
        .with_context(|| format!("failed to create {}", instances.display()))?;
    let path = instance_state_path(&state.id)?;
    let body = serde_json::to_vec_pretty(state).context("failed to encode instance state")?;
    tokio::fs::write(&path, body)
        .await
        .with_context(|| format!("failed to write {}", path.display()))?;
    Ok(())
}

async fn load_instance_state(id: &str) -> Result<InstanceState> {
    let path = instance_state_path(id)?;
    let raw = tokio::fs::read_to_string(&path)
        .await
        .with_context(|| format!("failed to read {}", path.display()))?;
    serde_json::from_str(&raw).with_context(|| format!("failed to parse {}", path.display()))
}

pub async fn inspect_instance(id: &str) -> Result<InstanceState> {
    load_instance_state(id).await
}

pub async fn list_events(lines: Option<usize>) -> Result<String> {
    let path = events_file()?;
    if !path.exists() {
        return Ok(String::new());
    }
    let raw = tokio::fs::read_to_string(&path)
        .await
        .with_context(|| format!("failed to read {}", path.display()))?;
    if let Some(n) = lines {
        Ok(tail_lines(&raw, n))
    } else {
        Ok(raw)
    }
}

pub async fn follow_instance_logs(id: &str) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncSeekExt};

    let state = load_instance_state(id).await?;
    let mut offset = 0u64;
    let mut idle_after_exit = 0u8;

    loop {
        let mut file = tokio::fs::File::open(&state.log_path)
            .await
            .with_context(|| format!("failed to open {}", state.log_path.display()))?;
        file.seek(std::io::SeekFrom::Start(offset)).await?;
        let mut buf = Vec::new();
        file.read_to_end(&mut buf).await?;
        if !buf.is_empty() {
            offset = offset.saturating_add(buf.len() as u64);
            print!("{}", String::from_utf8_lossy(&buf));
        }

        let running = is_process_running(state.pid);
        if !running {
            if buf.is_empty() {
                idle_after_exit = idle_after_exit.saturating_add(1);
            } else {
                idle_after_exit = 0;
            }
            if idle_after_exit >= 2 {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    Ok(())
}

pub async fn follow_run_logs(id: &str, mode: RunLogMode, journal_unit: Option<&str>) -> Result<()> {
    match mode {
        RunLogMode::Console => follow_instance_logs(id).await,
        RunLogMode::Journal => follow_journal_logs(id, journal_unit).await,
        RunLogMode::Both => {
            let id_owned = id.to_string();
            let unit = journal_unit.map(ToOwned::to_owned);
            let journal = tokio::spawn(async move {
                let _ = follow_journal_logs(&id_owned, unit.as_deref()).await;
            });
            let console_result = follow_instance_logs(id).await;
            journal.abort();
            console_result
        }
    }
}

pub async fn snapshot_instance(
    id: &str,
    out: Option<PathBuf>,
    stop_if_running: bool,
) -> Result<PathBuf> {
    let state = load_instance_state(id).await?;
    if is_process_running(state.pid) {
        if !stop_if_running {
            bail!("instance is running; stop it first or pass --stop");
        }
        stop_instance(StopOptions {
            instance: id.to_string(),
            force: true,
        })
        .await?;
    }
    if !state.rootfs_path.exists() {
        bail!(
            "instance rootfs does not exist: {}",
            state.rootfs_path.display()
        );
    }
    let out = out.unwrap_or_else(|| {
        state_root()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join("snapshots")
            .join(format!("{id}-{}.img", epoch_ms_now().unwrap_or_default()))
    });
    if let Some(parent) = out.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    tokio::fs::copy(&state.rootfs_path, &out)
        .await
        .with_context(|| format!("failed to snapshot to {}", out.display()))?;
    append_event(&RuntimeEvent {
        ts_epoch_ms: epoch_ms_now()?,
        action: "snapshot".to_string(),
        instance: id.to_string(),
        message: out.display().to_string(),
    })
    .await?;
    Ok(out)
}

pub async fn prune_runtime() -> Result<PruneSummary> {
    let mut removed_instances = 0usize;
    let mut removed_logs = 0usize;
    let dir = instances_dir()?;
    if dir.exists() {
        let mut rd = tokio::fs::read_dir(&dir)
            .await
            .with_context(|| format!("failed to read {}", dir.display()))?;
        while let Some(entry) = rd.next_entry().await.context("failed to read dir entry")? {
            let path = entry.path();
            if path.extension().and_then(|x| x.to_str()) != Some("json") {
                continue;
            }
            let raw = tokio::fs::read_to_string(&path)
                .await
                .with_context(|| format!("failed to read {}", path.display()))?;
            let state: InstanceState = serde_json::from_str(&raw)
                .with_context(|| format!("failed to parse {}", path.display()))?;
            if is_process_running(state.pid) {
                continue;
            }
            tokio::fs::remove_file(&path)
                .await
                .with_context(|| format!("failed to remove {}", path.display()))?;
            removed_instances += 1;
            if state.log_path.exists() {
                tokio::fs::remove_file(&state.log_path)
                    .await
                    .with_context(|| format!("failed to remove {}", state.log_path.display()))?;
                removed_logs += 1;
            }
            if let Some(secret_dir) = state.secret_dir.as_ref() {
                if secret_dir.exists() {
                    tokio::fs::remove_dir_all(secret_dir)
                        .await
                        .with_context(|| format!("failed to remove {}", secret_dir.display()))?;
                }
            }
        }
    }
    Ok(PruneSummary {
        removed_instances,
        removed_logs,
    })
}

pub async fn runtime_disk_usage() -> Result<DiskUsage> {
    let state_dir = state_root()?;
    let state_bytes = dir_size(state_dir.join("instances")).await?;
    let log_bytes = dir_size(state_dir.join("logs")).await?;

    let mut rootfs_bytes = 0u64;
    let dir = instances_dir()?;
    if dir.exists() {
        let mut rd = tokio::fs::read_dir(&dir)
            .await
            .with_context(|| format!("failed to read {}", dir.display()))?;
        while let Some(entry) = rd.next_entry().await.context("failed to read dir entry")? {
            let path = entry.path();
            if path.extension().and_then(|x| x.to_str()) != Some("json") {
                continue;
            }
            let raw = tokio::fs::read_to_string(&path)
                .await
                .with_context(|| format!("failed to read {}", path.display()))?;
            let state: InstanceState = serde_json::from_str(&raw)
                .with_context(|| format!("failed to parse {}", path.display()))?;
            if let Ok(meta) = tokio::fs::metadata(&state.rootfs_path).await {
                rootfs_bytes = rootfs_bytes.saturating_add(meta.len());
            }
        }
    }
    let total_bytes = state_bytes
        .saturating_add(log_bytes)
        .saturating_add(rootfs_bytes);
    Ok(DiskUsage {
        state_bytes,
        log_bytes,
        rootfs_bytes,
        total_bytes,
    })
}

fn resolve_exec_bin(custom: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = custom {
        if path.exists() {
            return Ok(path.to_path_buf());
        }
        bail!("specified exec binary does not exist: {}", path.display());
    }

    if let Some(found) = find_in_path("ssh") {
        return Ok(found);
    }

    bail!("ssh not found in PATH; pass --exec-bin <path>")
}

pub(crate) fn find_in_path(bin: &str) -> Option<PathBuf> {
    let path_env = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_env) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn prepare_secret_dir(instance: &str, secrets: &[SecretSpec]) -> Result<Option<PathBuf>> {
    if secrets.is_empty() {
        return Ok(None);
    }
    let secret_dir = state_root()?.join("secrets").join(instance);
    std::fs::create_dir_all(&secret_dir)
        .with_context(|| format!("failed to create {}", secret_dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&secret_dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("failed to chmod {}", secret_dir.display()))?;
    }

    for secret in secrets {
        let out = secret_dir.join(&secret.guest_name);
        std::fs::copy(&secret.host_path, &out).with_context(|| {
            format!(
                "failed to copy secret {} -> {}",
                secret.host_path.display(),
                out.display()
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o600))
                .with_context(|| format!("failed to chmod {}", out.display()))?;
        }
    }

    Ok(Some(secret_dir))
}

async fn wait_for_ssh_ready(state: &InstanceState, timeout: Duration) -> Result<()> {
    let ssh = state
        .ssh
        .as_ref()
        .ok_or_else(|| anyhow!("--wait-ssh requires --ssh-port"))?;
    let exec_bin = resolve_exec_bin(None)?;
    let start = SystemTime::now();
    loop {
        let mut cmd = TokioCommand::new(&exec_bin);
        cmd.arg("-o").arg("StrictHostKeyChecking=no");
        cmd.arg("-o").arg("UserKnownHostsFile=/dev/null");
        cmd.arg("-o").arg("BatchMode=yes");
        cmd.arg("-o").arg("ConnectTimeout=3");
        cmd.arg("-p").arg(ssh.port.to_string());
        if let Some(key) = ssh.key_path.as_ref() {
            cmd.arg("-i").arg(key);
        }
        cmd.arg(format!("{}@{}", ssh.user, ssh.host));
        cmd.arg("--");
        cmd.arg("true");
        let output = cmd.output().await.context("failed to execute ssh")?;
        if output.status.success() {
            return Ok(());
        }
        let last_err = String::from_utf8_lossy(&output.stderr).trim().to_string();

        if start.elapsed().unwrap_or_default() >= timeout {
            let tail = tail_instance_log(state, 40).await.unwrap_or_default();
            bail!(
                "ssh readiness timed out after {}s. last_error='{}'. recent console:\n{}",
                timeout.as_secs(),
                if last_err.is_empty() {
                    "<none>"
                } else {
                    &last_err
                },
                tail
            );
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn wait_for_http_ready(
    state: &InstanceState,
    urls: &[String],
    timeout: Duration,
) -> Result<()> {
    let mut parsed = Vec::with_capacity(urls.len());
    for raw in urls {
        let url = Url::parse(raw).with_context(|| format!("invalid --wait-http url: {raw}"))?;
        parsed.push(url);
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .context("failed to build HTTP client")?;
    let start = SystemTime::now();
    let mut last_err: Option<String> = None;

    loop {
        let mut all_ready = true;
        for url in &parsed {
            match client.get(url.clone()).send().await {
                Ok(resp) if resp.status().is_success() => {}
                Ok(resp) => {
                    all_ready = false;
                    last_err = Some(format!("{url} => status {}", resp.status()));
                }
                Err(err) => {
                    all_ready = false;
                    last_err = Some(format!("{url} => {err}"));
                }
            }
        }
        if all_ready {
            return Ok(());
        }

        if start.elapsed().unwrap_or_default() >= timeout {
            let tail = tail_instance_log(state, 40).await.unwrap_or_default();
            bail!(
                "http readiness timed out after {}s. last_error='{}'. recent console:\n{}",
                timeout.as_secs(),
                last_err.as_deref().unwrap_or("<none>"),
                tail
            );
        }
        tokio::time::sleep(Duration::from_millis(600)).await;
    }
}

async fn follow_journal_logs(id: &str, unit: Option<&str>) -> Result<()> {
    let state = load_instance_state(id).await?;
    let ssh = state
        .ssh
        .as_ref()
        .ok_or_else(|| anyhow!("instance has no ssh config; run with --ssh-port first"))?;
    let exec_bin = resolve_exec_bin(None)?;
    let mut cmd = TokioCommand::new(exec_bin);
    cmd.arg("-o").arg("StrictHostKeyChecking=no");
    cmd.arg("-o").arg("UserKnownHostsFile=/dev/null");
    cmd.arg("-o").arg("BatchMode=yes");
    cmd.arg("-o").arg("ConnectTimeout=5");
    cmd.arg("-p").arg(ssh.port.to_string());
    if let Some(key) = ssh.key_path.as_ref() {
        cmd.arg("-i").arg(key);
    }
    cmd.arg(format!("{}@{}", ssh.user, ssh.host));
    cmd.arg("--");
    cmd.arg("journalctl");
    cmd.arg("-f");
    cmd.arg("-n");
    cmd.arg("200");
    cmd.arg("-o");
    cmd.arg("cat");
    if let Some(unit_name) = unit {
        cmd.arg("-u");
        cmd.arg(unit_name);
    }
    cmd.stdout(Stdio::inherit()).stderr(Stdio::inherit());
    let status = cmd
        .status()
        .await
        .context("failed to stream journal logs")?;
    if !status.success() {
        bail!("journal log stream failed with status {status}");
    }
    Ok(())
}

async fn tail_instance_log(state: &InstanceState, lines: usize) -> Result<String> {
    let raw = tokio::fs::read_to_string(&state.log_path)
        .await
        .with_context(|| format!("failed to read {}", state.log_path.display()))?;
    Ok(tail_lines(&raw, lines))
}

pub(crate) fn create_cloud_init_seed(
    user_data: &Path,
    meta_data: &Path,
    ssh_pub_key: Option<&str>,
) -> Result<PathBuf> {
    if !user_data.exists() {
        bail!("cloud-init user-data not found: {}", user_data.display());
    }
    if !meta_data.exists() {
        bail!("cloud-init meta-data not found: {}", meta_data.display());
    }
    let bin = find_in_path("cloud-localds")
        .ok_or_else(|| anyhow!("cloud-localds not found in PATH; install cloud-image-utils"))?;
    let cloud_init_dir = state_root()?.join("cloud-init");
    let out = cloud_init_dir.join(format!("seed-{}.img", epoch_ms_now().unwrap_or_default()));
    std::fs::create_dir_all(&cloud_init_dir)
        .with_context(|| format!("failed to create {}", cloud_init_dir.display()))?;
    let rendered_user_data = render_user_data(user_data, ssh_pub_key, &cloud_init_dir)?;
    let status = StdCommand::new(bin)
        .arg(&out)
        .arg(&rendered_user_data)
        .arg(meta_data)
        .status()
        .context("failed to execute cloud-localds")?;
    if !status.success() {
        bail!("cloud-localds failed with status {status}");
    }
    Ok(out)
}

fn render_user_data(
    user_data: &Path,
    ssh_pub_key: Option<&str>,
    out_dir: &Path,
) -> Result<PathBuf> {
    let raw = std::fs::read_to_string(user_data)
        .with_context(|| format!("failed to read {}", user_data.display()))?;
    let rendered = if raw.contains("REPLACE_WITH_YOUR_PUBLIC_KEY") {
        let key = ssh_pub_key.ok_or_else(|| {
            anyhow!(
                "cloud-init template requires SSH key placeholder replacement; pass --ssh-pub-key or --ssh-key"
            )
        })?;
        raw.replace("REPLACE_WITH_YOUR_PUBLIC_KEY", key)
    } else {
        raw
    };
    let out_path = out_dir.join(format!(
        "user-data-rendered-{}.yaml",
        epoch_ms_now().unwrap_or_default()
    ));
    std::fs::write(&out_path, rendered)
        .with_context(|| format!("failed to write {}", out_path.display()))?;
    Ok(out_path)
}

pub(crate) fn resolve_ssh_public_key(options: &RunOptions) -> Result<Option<String>> {
    if let Some(path) = options.ssh_pub_key.as_ref() {
        let key = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        return Ok(Some(key.trim().to_string()));
    }
    if let Some(path) = options.ssh_key.as_ref() {
        let pub_path = PathBuf::from(format!("{}.pub", path.display()));
        if pub_path.exists() {
            let key = std::fs::read_to_string(&pub_path)
                .with_context(|| format!("failed to read {}", pub_path.display()))?;
            return Ok(Some(key.trim().to_string()));
        }
    }
    Ok(None)
}

async fn append_event(event: &RuntimeEvent) -> Result<()> {
    let path = events_file()?;
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let line = serde_json::to_string(event).context("failed to encode runtime event")?;
    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .await
        .with_context(|| format!("failed to open {}", path.display()))?;
    use tokio::io::AsyncWriteExt;
    file.write_all(line.as_bytes()).await?;
    file.write_all(b"\n").await?;
    Ok(())
}

async fn dir_size(path: PathBuf) -> Result<u64> {
    if !path.exists() {
        return Ok(0);
    }
    let mut total = 0u64;
    let mut rd = tokio::fs::read_dir(&path)
        .await
        .with_context(|| format!("failed to read {}", path.display()))?;
    while let Some(entry) = rd.next_entry().await.context("failed to read dir entry")? {
        let meta = entry.metadata().await?;
        if meta.is_file() {
            total = total.saturating_add(meta.len());
        }
    }
    Ok(total)
}

fn epoch_ms_now() -> Result<u128> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("clock before unix epoch")?
        .as_millis())
}

#[cfg(unix)]
fn is_process_running(pid: u32) -> bool {
    // SAFETY: libc::kill with signal 0 is a standard liveness check.
    let result = unsafe { libc::kill(pid as i32, 0) };
    if result != 0 {
        return std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
    }

    // kill(pid, 0) returns 0 for zombies too — check /proc/<pid>/status
    if let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) {
        for line in status.lines() {
            if let Some(state) = line.strip_prefix("State:") {
                if state.contains('Z') {
                    // Zombie — try to reap it
                    // SAFETY: WNOHANG waitpid on a known pid.
                    unsafe {
                        libc::waitpid(pid as i32, std::ptr::null_mut(), libc::WNOHANG);
                    }
                    return false;
                }
                break;
            }
        }
    }

    true
}

#[cfg(windows)]
fn is_process_running(pid: u32) -> bool {
    let filter = format!("PID eq {pid}");
    let output = std::process::Command::new("tasklist")
        .arg("/FI")
        .arg(filter)
        .output();
    match output {
        Ok(out) if out.status.success() => {
            let body = String::from_utf8_lossy(&out.stdout);
            body.contains(&pid.to_string())
        }
        _ => false,
    }
}

async fn wait_for_exit(pid: u32, timeout: Duration) -> bool {
    let start = SystemTime::now();
    loop {
        if !is_process_running(pid) {
            return true;
        }
        if let Ok(elapsed) = start.elapsed() {
            if elapsed >= timeout {
                return false;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[cfg(unix)]
async fn stop_pid(pid: u32, force: bool) -> Result<()> {
    let signal = if force { libc::SIGKILL } else { libc::SIGTERM };
    // SAFETY: sending a signal to a known pid.
    let rc = unsafe { libc::kill(pid as i32, signal) };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    bail!("failed to signal process {pid}: {err}");
}

#[cfg(windows)]
async fn stop_pid(pid: u32, force: bool) -> Result<()> {
    let mut cmd = std::process::Command::new("taskkill");
    cmd.arg("/PID").arg(pid.to_string());
    if force {
        cmd.arg("/F");
    }
    let status = cmd.status().context("failed to run taskkill")?;
    if !status.success() {
        bail!("taskkill failed for pid {pid} with status {status}");
    }
    Ok(())
}

fn tail_lines(input: &str, lines: usize) -> String {
    if lines == 0 {
        return String::new();
    }
    let mut all: Vec<&str> = input.lines().collect();
    if all.len() > lines {
        all = all.split_off(all.len() - lines);
    }
    if all.is_empty() {
        String::new()
    } else {
        format!("{}\n", all.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, OnceLock};
    use tempfile::tempdir;

    fn env_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    fn base_run_options() -> RunOptions {
        RunOptions {
            instance: "vmtest".to_string(),
            backend: HypervisorBackend::Qemu,
            kernel: None,
            rootfs: PathBuf::from("/tmp/rootfs.img"),
            hypervisor_bin: None,
            memory_mib: 1024,
            cpus: 1,
            ssh_port: None,
            ssh_user: "root".to_string(),
            ssh_key: None,
            ssh_pub_key: None,
            boot_args: vec![],
            extra_args: vec![],
            port_mappings: vec![],
            mounts: vec![],
            cloud_init_user_data: None,
            cloud_init_meta_data: None,
            secret_files: vec![],
            wait_ssh: false,
            wait_http: vec![],
            wait_timeout_secs: 30,
            log_mode: RunLogMode::Console,
            log_journal_unit: None,
            no_kvm: false,
        }
    }

    #[test]
    fn qemu_args_include_kernel_and_rootfs() {
        let opts = RunOptions {
            kernel: Some(PathBuf::from("/tmp/vmlinuz")),
            memory_mib: 256,
            cpus: 2,
            ssh_port: Some(2222),
            boot_args: vec!["panic=1".to_string()],
            no_kvm: true,
            ..base_run_options()
        };
        let plan =
            backends::build_launch(HypervisorBackend::Qemu, &opts, Path::new("/tmp/serial.log"))
                .unwrap();
        assert!(plan.args.iter().any(|v| v == "/tmp/vmlinuz"));
        assert!(plan.args.iter().any(|v| v.contains("file=/tmp/rootfs.img")));
        assert!(plan
            .args
            .iter()
            .any(|v| v.contains("hostfwd=tcp::2222-:22")));
        assert!(plan.args.iter().any(|v| v.contains("panic=1")));
        assert!(!plan.args.iter().any(|v| v == "-enable-kvm"));
    }

    #[test]
    fn qemu_args_without_kernel_boots_from_disk() {
        let opts = base_run_options();
        let plan =
            backends::build_launch(HypervisorBackend::Qemu, &opts, Path::new("/tmp/serial.log"))
                .unwrap();
        assert!(plan.args.iter().any(|v| v.contains("file=/tmp/rootfs.img")));
        assert!(plan.args.iter().any(|v| v == "-enable-kvm"));
        assert!(plan.args.iter().any(|v| v == "-boot"));
        assert!(!plan.args.iter().any(|v| v == "-kernel"));
        assert!(!plan.args.iter().any(|v| v == "-append"));
    }

    #[test]
    fn qemu_args_support_mounts_and_port_maps() {
        let opts = RunOptions {
            memory_mib: 512,
            ssh_user: "ubuntu".to_string(),
            port_mappings: vec![PortMapping {
                host: 8080,
                guest: 80,
            }],
            mounts: vec![MountSpec {
                host_path: PathBuf::from("/tmp"),
                guest_path: "/mnt/host".to_string(),
                readonly: true,
            }],
            secret_files: vec![SecretSpec {
                host_path: PathBuf::from("/tmp/secret.txt"),
                guest_name: "token".to_string(),
            }],
            ..base_run_options()
        };
        let plan =
            backends::build_launch(HypervisorBackend::Qemu, &opts, Path::new("/tmp/serial.log"))
                .unwrap();
        assert!(plan
            .args
            .iter()
            .any(|s| s.contains("hostfwd=tcp::8080-:80")));
        assert!(plan.args.iter().any(|s| s.contains("mount_tag=mnt0")));
        assert!(plan.args.iter().any(|s| s.contains("mount_tag=secrets")));
    }

    #[test]
    fn tail_lines_returns_last_lines() {
        let out = tail_lines("a\nb\nc\nd\n", 2);
        assert_eq!(out, "c\nd\n");
    }

    #[test]
    fn tail_lines_zero_returns_empty() {
        assert_eq!(tail_lines("a\nb\n", 0), "");
    }

    #[test]
    fn qemu_args_requires_meta_data_when_user_data_set() {
        let dir = tempdir().unwrap();
        let user_data = dir.path().join("user-data.yaml");
        std::fs::write(&user_data, "#cloud-config\n").unwrap();

        let opts = RunOptions {
            cloud_init_user_data: Some(user_data),
            cloud_init_meta_data: None,
            ..base_run_options()
        };
        let err =
            backends::build_launch(HypervisorBackend::Qemu, &opts, Path::new("/tmp/serial.log"))
                .unwrap_err();
        assert!(err
            .to_string()
            .contains("--cloud-init-meta-data is required"));
    }

    #[test]
    fn resolve_ssh_public_key_prefers_explicit_pub_key() {
        let dir = tempdir().unwrap();
        let pub_path = dir.path().join("id_ed25519.pub");
        std::fs::write(&pub_path, "ssh-ed25519 AAAATEST user@host\n").unwrap();
        let opts = RunOptions {
            ssh_pub_key: Some(pub_path),
            ..base_run_options()
        };
        let key = resolve_ssh_public_key(&opts).unwrap();
        assert_eq!(key.as_deref(), Some("ssh-ed25519 AAAATEST user@host"));
    }

    #[test]
    fn resolve_ssh_public_key_falls_back_to_private_key_pub() {
        let dir = tempdir().unwrap();
        let key_path = dir.path().join("id_ed25519");
        let key_pub_path = dir.path().join("id_ed25519.pub");
        std::fs::write(&key_path, "PRIVATE").unwrap();
        std::fs::write(&key_pub_path, "ssh-ed25519 AAAAFALLBACK user@host\n").unwrap();
        let opts = RunOptions {
            ssh_key: Some(key_path),
            ..base_run_options()
        };
        let key = resolve_ssh_public_key(&opts).unwrap();
        assert_eq!(key.as_deref(), Some("ssh-ed25519 AAAAFALLBACK user@host"));
    }

    #[test]
    fn render_user_data_replaces_placeholder() {
        let dir = tempdir().unwrap();
        let input = dir.path().join("user-data.yaml");
        std::fs::write(
            &input,
            "#cloud-config\nssh_authorized_keys:\n- REPLACE_WITH_YOUR_PUBLIC_KEY\n",
        )
        .unwrap();
        let rendered =
            render_user_data(&input, Some("ssh-ed25519 AAAAKEY user@host"), dir.path()).unwrap();
        let body = std::fs::read_to_string(rendered).unwrap();
        assert!(body.contains("ssh-ed25519 AAAAKEY user@host"));
        assert!(!body.contains("REPLACE_WITH_YOUR_PUBLIC_KEY"));
    }

    #[test]
    fn render_user_data_requires_key_when_placeholder_exists() {
        let dir = tempdir().unwrap();
        let input = dir.path().join("user-data.yaml");
        std::fs::write(&input, "REPLACE_WITH_YOUR_PUBLIC_KEY").unwrap();
        let err = render_user_data(&input, None, dir.path()).unwrap_err();
        assert!(err
            .to_string()
            .contains("requires SSH key placeholder replacement"));
    }

    #[test]
    fn prepare_secret_dir_copies_secret_files() {
        let _guard = env_lock().lock().unwrap();
        let dir = tempdir().unwrap();
        let state_dir = dir.path().join("state");
        std::env::set_var("MICROVM_STATE_DIR", &state_dir);

        let secret_src = dir.path().join("token.txt");
        std::fs::write(&secret_src, "super-secret").unwrap();
        let prepared = prepare_secret_dir(
            "vm-secret",
            &[SecretSpec {
                host_path: secret_src,
                guest_name: "api-token".to_string(),
            }],
        )
        .unwrap()
        .unwrap();
        let staged = prepared.join("api-token");
        assert!(staged.exists());
        assert_eq!(std::fs::read_to_string(staged).unwrap(), "super-secret");

        std::env::remove_var("MICROVM_STATE_DIR");
    }
}
