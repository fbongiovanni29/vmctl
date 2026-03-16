use std::path::PathBuf;

use clap::{Parser, Subcommand};
use vmctl::{
    exec_instance, follow_run_logs, generate_keypair, inspect_instance, instance_logs, list_events,
    list_instances, list_local_images, list_tags, local_image_cache_du, prune_local_images,
    prune_runtime, pull_image, push_image, registry_doctor, remove_instance, remove_local_image,
    run_instance, run_packer_build, runtime_disk_usage, snapshot_instance, stop_instance,
    BuildOptions, ExecOptions, HypervisorBackend, ListTagsOptions, LogsOptions, MountSpec,
    PortMapping, PullOptions, PushOptions, RegistryDoctorOptions, RemoveOptions, RunLogMode,
    RunOptions, SecretSpec, StopOptions,
};

#[derive(Debug, Parser)]
#[command(name = "vmctl", about = "VM management CLI — run, build, and distribute virtual machines with microVM-grade isolation")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Commands {
    Push {
        #[arg(long)]
        registry: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        reference: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        microvm_manifest: PathBuf,
        #[arg(long)]
        sign_key: Option<PathBuf>,
        #[arg(long)]
        auth_token: Option<String>,
    },
    Pull {
        #[arg(long)]
        registry: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        reference: String,
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long)]
        verify_key: Option<PathBuf>,
        #[arg(long)]
        trust_policy: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        require_signature: bool,
        #[arg(long)]
        allow_unsigned: Option<bool>,
        #[arg(long)]
        auth_token: Option<String>,
    },
    ListTags {
        #[arg(long)]
        registry: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        auth_token: Option<String>,
    },
    Keygen {
        #[arg(long)]
        sign_key: PathBuf,
        #[arg(long)]
        verify_key: PathBuf,
    },
    Build {
        #[arg(long)]
        template: PathBuf,
        #[arg(long = "var-file")]
        var_files: Vec<PathBuf>,
        #[arg(long)]
        packer_bin: Option<PathBuf>,
        #[arg(long)]
        artifact: Option<PathBuf>,
        #[arg(long)]
        microvm_manifest: Option<PathBuf>,
    },
    Run {
        #[arg(long)]
        instance: String,
        #[arg(long)]
        kernel: Option<PathBuf>,
        #[arg(long)]
        rootfs: Option<PathBuf>,
        #[arg(long)]
        from_registry: Option<String>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        reference: Option<String>,
        #[arg(long)]
        pull_dir: Option<PathBuf>,
        #[arg(long)]
        auth_token: Option<String>,
        #[arg(long, value_enum, default_value_t = HypervisorBackend::Qemu)]
        backend: HypervisorBackend,
        #[arg(long)]
        hypervisor_bin: Option<PathBuf>,
        #[arg(long, default_value_t = 1024)]
        memory_mib: u32,
        #[arg(long, default_value_t = 1)]
        cpus: u8,
        #[arg(long)]
        ssh_port: Option<u16>,
        #[arg(long)]
        ssh_user: Option<String>,
        #[arg(long)]
        ssh_key: Option<PathBuf>,
        #[arg(long)]
        ssh_pub_key: Option<PathBuf>,
        #[arg(long)]
        boot_arg: Vec<String>,
        #[arg(long)]
        no_kvm: bool,
        #[arg(short = 'd', long)]
        detach: bool,
        #[arg(long)]
        arg: Vec<String>,
        #[arg(short = 'p', long = "publish")]
        publish: Vec<String>,
        #[arg(long = "mount")]
        mounts: Vec<String>,
        #[arg(long = "secret-file")]
        secret_files: Vec<String>,
        #[arg(long)]
        cloud_init_user_data: Option<PathBuf>,
        #[arg(long)]
        cloud_init_meta_data: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        wait_ssh: bool,
        #[arg(long = "wait-http")]
        wait_http: Vec<String>,
        #[arg(long, default_value_t = 60)]
        wait_timeout_secs: u64,
        #[arg(long, value_enum, default_value_t = LogModeArg::Console)]
        log_mode: LogModeArg,
        #[arg(long)]
        log_unit: Option<String>,
    },
    Exec {
        #[arg(long)]
        instance: String,
        #[arg(long)]
        exec_bin: Option<PathBuf>,
        #[arg(num_args = 0..)]
        cmd: Vec<String>,
    },
    Ps,
    Stop {
        #[arg(long)]
        instance: String,
        #[arg(long)]
        force: bool,
    },
    Rm {
        #[arg(long)]
        instance: String,
        #[arg(long)]
        force: bool,
    },
    Logs {
        #[arg(long)]
        instance: String,
        #[arg(long)]
        lines: Option<usize>,
    },
    Inspect {
        #[arg(long)]
        instance: String,
    },
    Events {
        #[arg(long)]
        lines: Option<usize>,
    },
    Snapshot {
        #[arg(long)]
        instance: String,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        stop: bool,
    },
    Prune,
    Du,
    ImagesLs,
    ImagesRm {
        #[arg(long)]
        name: String,
        #[arg(long)]
        reference: String,
    },
    ImagesPrune,
    ImagesDu,
    Registry {
        #[command(subcommand)]
        command: RegistryCommands,
    },
    Compose {
        #[command(subcommand)]
        command: ComposeCommands,
    },
}

#[derive(Debug, Subcommand)]
enum RegistryCommands {
    Doctor {
        #[arg(long)]
        registry: Option<String>,
        #[arg(long, default_value_t = 5)]
        timeout_secs: u64,
    },
}

#[derive(Debug, Subcommand)]
enum ComposeCommands {
    Up {
        #[arg(long)]
        file: PathBuf,
        #[arg(short = 'd', long)]
        detach: bool,
    },
    Down {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        force: bool,
    },
    Ps {
        #[arg(long)]
        file: PathBuf,
    },
}

#[derive(Debug, serde::Deserialize)]
struct ComposeConfig {
    services: std::collections::HashMap<String, ComposeService>,
}

#[derive(Debug, serde::Deserialize)]
struct ComposeService {
    instance: Option<String>,
    rootfs: PathBuf,
    #[serde(default)]
    kernel: Option<PathBuf>,
    #[serde(default = "default_memory")]
    memory_mib: u32,
    #[serde(default = "default_cpus")]
    cpus: u8,
    #[serde(default)]
    ssh_port: Option<u16>,
    #[serde(default)]
    ssh_user: Option<String>,
    #[serde(default)]
    ssh_key: Option<PathBuf>,
    #[serde(default)]
    ssh_pub_key: Option<PathBuf>,
    #[serde(default)]
    publish: Vec<String>,
    #[serde(default)]
    mount: Vec<String>,
    #[serde(default)]
    secret_file: Vec<String>,
    #[serde(default)]
    cloud_init_user_data: Option<PathBuf>,
    #[serde(default)]
    cloud_init_meta_data: Option<PathBuf>,
    #[serde(default)]
    wait_ssh: bool,
    #[serde(default)]
    wait_http: Vec<String>,
    #[serde(default = "default_wait_timeout")]
    wait_timeout_secs: u64,
    #[serde(default)]
    no_kvm: bool,
    #[serde(default)]
    backend: Option<HypervisorBackend>,
}

fn default_memory() -> u32 {
    1024
}

fn default_cpus() -> u8 {
    1
}

fn default_wait_timeout() -> u64 {
    60
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum LogModeArg {
    Console,
    Journal,
    Both,
}

impl From<LogModeArg> for RunLogMode {
    fn from(value: LogModeArg) -> Self {
        match value {
            LogModeArg::Console => RunLogMode::Console,
            LogModeArg::Journal => RunLogMode::Journal,
            LogModeArg::Both => RunLogMode::Both,
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Push {
            registry,
            name,
            reference,
            file,
            microvm_manifest,
            sign_key,
            auth_token,
        } => {
            let digest = push_image(PushOptions {
                registry,
                name,
                reference,
                file,
                microvm_manifest,
                sign_key,
                auth_token,
            })
            .await?;
            println!("pushed manifest digest: {digest}");
        }
        Commands::Pull {
            registry,
            name,
            reference,
            out_dir,
            verify_key,
            trust_policy,
            require_signature,
            allow_unsigned,
            auth_token,
        } => {
            let allow_unsigned = allow_unsigned.unwrap_or(true);
            let files = pull_image(PullOptions {
                registry,
                name,
                reference,
                out_dir,
                verify_key,
                trust_policy,
                require_signature,
                allow_unsigned,
                auth_token,
            })
            .await?;
            for file in files {
                println!("pulled: {}", file.display());
            }
        }
        Commands::ListTags {
            registry,
            name,
            auth_token,
        } => {
            let tags = list_tags(ListTagsOptions {
                registry,
                name,
                auth_token,
            })
            .await?;
            for tag in tags {
                println!("{tag}");
            }
        }
        Commands::Keygen {
            sign_key,
            verify_key,
        } => {
            generate_keypair(sign_key.clone(), verify_key.clone()).await?;
            println!(
                "generated keys: sign={}, verify={}",
                sign_key.display(),
                verify_key.display()
            );
        }
        Commands::Build {
            template,
            var_files,
            packer_bin,
            artifact,
            microvm_manifest,
        } => {
            run_packer_build(BuildOptions {
                template,
                var_files,
                packer_bin,
                artifact,
                microvm_manifest,
            })
            .await?;
            println!("packer build completed");
        }
        Commands::Run {
            instance,
            kernel,
            rootfs,
            from_registry,
            name,
            reference,
            pull_dir,
            auth_token,
            backend,
            hypervisor_bin,
            memory_mib,
            cpus,
            ssh_port,
            ssh_user,
            ssh_key,
            ssh_pub_key,
            boot_arg,
            no_kvm,
            detach,
            arg,
            publish,
            mounts,
            secret_files,
            cloud_init_user_data,
            cloud_init_meta_data,
            wait_ssh,
            wait_http,
            wait_timeout_secs,
            log_mode,
            log_unit,
        } => {
            let mut rootfs = rootfs;
            if let Some(registry) = from_registry {
                let name =
                    name.ok_or_else(|| anyhow::anyhow!("--name required with --from-registry"))?;
                let reference = reference
                    .ok_or_else(|| anyhow::anyhow!("--reference required with --from-registry"))?;
                let out_dir = pull_dir.unwrap_or_else(|| PathBuf::from("artifacts/pulled-run"));
                let _ = pull_image(PullOptions {
                    registry,
                    name,
                    reference,
                    out_dir: out_dir.clone(),
                    verify_key: None,
                    trust_policy: None,
                    require_signature: false,
                    allow_unsigned: true,
                    auth_token,
                })
                .await?;
                let candidate = out_dir.join("rootfs.img");
                rootfs = if candidate.exists() {
                    Some(candidate)
                } else {
                    Some(find_rootfs_blob(&out_dir)?)
                };
            }
            let rootfs = rootfs.ok_or_else(|| {
                anyhow::anyhow!("--rootfs required unless --from-registry is used")
            })?;
            if ssh_port.is_some() && ssh_user.is_none() {
                anyhow::bail!(
                    "--ssh-user is required when --ssh-port is set (e.g. --ssh-user ubuntu)"
                );
            }
            let ssh_user = ssh_user.unwrap_or_default();
            let port_mappings = parse_port_mappings(&publish)?;
            let mounts = parse_mounts(&mounts)?;
            let secret_files = parse_secret_files(&secret_files)?;
            let instance = run_instance(RunOptions {
                instance,
                backend,
                kernel,
                rootfs,
                hypervisor_bin,
                memory_mib,
                cpus,
                ssh_port,
                ssh_user,
                ssh_key,
                ssh_pub_key,
                boot_args: boot_arg,
                extra_args: arg,
                port_mappings,
                mounts,
                secret_files,
                cloud_init_user_data,
                cloud_init_meta_data,
                wait_ssh,
                wait_http,
                wait_timeout_secs,
                log_mode: log_mode.into(),
                log_journal_unit: log_unit.clone(),
                no_kvm,
            })
            .await?;
            println!("instance id: {}", instance.id);
            println!("pid: {}", instance.pid);
            println!("log: {}", instance.log_path.display());
            if !detach {
                follow_run_logs(&instance.id, log_mode.into(), log_unit.as_deref()).await?;
            }
        }
        Commands::Exec {
            instance,
            exec_bin,
            cmd,
        } => {
            exec_instance(ExecOptions {
                instance,
                command: cmd,
                exec_bin,
            })
            .await?;
        }
        Commands::Ps => {
            let instances = list_instances().await?;
            if instances.is_empty() {
                println!("no instances");
            } else {
                for item in instances {
                    let state = if item.running { "running" } else { "stopped" };
                    println!("{}\t{}\t{}", item.id, item.pid, state);
                }
            }
        }
        Commands::Stop { instance, force } => {
            stop_instance(StopOptions { instance, force }).await?;
            println!("stopped");
        }
        Commands::Rm { instance, force } => {
            remove_instance(RemoveOptions { instance, force }).await?;
            println!("removed");
        }
        Commands::Logs { instance, lines } => {
            let text = instance_logs(LogsOptions { instance, lines }).await?;
            print!("{text}");
        }
        Commands::Inspect { instance } => {
            let state = inspect_instance(&instance).await?;
            println!("{}", serde_json::to_string_pretty(&state)?);
        }
        Commands::Events { lines } => {
            let text = list_events(lines).await?;
            print!("{text}");
        }
        Commands::Snapshot {
            instance,
            out,
            stop,
        } => {
            let path = snapshot_instance(&instance, out, stop).await?;
            println!("snapshot: {}", path.display());
        }
        Commands::Prune => {
            let result = prune_runtime().await?;
            println!(
                "pruned instances={}, logs={}",
                result.removed_instances, result.removed_logs
            );
        }
        Commands::Du => {
            let du = runtime_disk_usage().await?;
            println!("{}", serde_json::to_string_pretty(&du)?);
        }
        Commands::ImagesLs => {
            let images = list_local_images().await?;
            if images.is_empty() {
                println!("no local images");
            } else {
                for image in images {
                    println!(
                        "{}\t{}\t{}\t{} layers",
                        image.name,
                        image.reference,
                        image.manifest_digest,
                        image.layers.len()
                    );
                }
            }
        }
        Commands::ImagesRm { name, reference } => {
            let removed = remove_local_image(&name, &reference).await?;
            if removed {
                println!("removed");
            } else {
                println!("not found");
            }
        }
        Commands::ImagesPrune => {
            let summary = prune_local_images().await?;
            println!(
                "pruned records={}, blobs={}",
                summary.removed_records, summary.removed_blobs
            );
        }
        Commands::ImagesDu => {
            let bytes = local_image_cache_du().await?;
            println!("{bytes}");
        }
        Commands::Registry { command } => match command {
            RegistryCommands::Doctor {
                registry,
                timeout_secs,
            } => {
                let report = registry_doctor(RegistryDoctorOptions {
                    registry,
                    timeout_secs,
                })
                .await?;
                for check in &report.checks {
                    let status = if check.ok { "PASS" } else { "FAIL" };
                    println!("[{status}] {}\t{}", check.name, check.detail);
                }
                if report.ok {
                    println!("registry doctor: healthy");
                } else {
                    println!("registry doctor: issues found");
                    std::process::exit(1);
                }
            }
        },
        Commands::Compose { command } => match command {
            ComposeCommands::Up { file, detach } => {
                let compose = load_compose_file(&file)?;
                for (service_name, service) in compose.services {
                    let instance_name = service.instance.unwrap_or(service_name.clone());
                    let port_mappings = parse_port_mappings(&service.publish)?;
                    let mounts = parse_mounts(&service.mount)?;
                    let secret_files = parse_secret_files(&service.secret_file)?;
                    if service.ssh_port.is_some() && service.ssh_user.is_none() {
                        anyhow::bail!(
                            "service '{}': ssh_user is required when ssh_port is set",
                            service_name
                        );
                    }
                    let instance = run_instance(RunOptions {
                        instance: instance_name.clone(),
                        backend: service.backend.unwrap_or_default(),
                        kernel: service.kernel,
                        rootfs: service.rootfs,
                        hypervisor_bin: None,
                        memory_mib: service.memory_mib,
                        cpus: service.cpus,
                        ssh_port: service.ssh_port,
                        ssh_user: service.ssh_user.unwrap_or_default(),
                        ssh_key: service.ssh_key,
                        ssh_pub_key: service.ssh_pub_key,
                        boot_args: Vec::new(),
                        extra_args: Vec::new(),
                        port_mappings,
                        mounts,
                        secret_files,
                        cloud_init_user_data: service.cloud_init_user_data,
                        cloud_init_meta_data: service.cloud_init_meta_data,
                        wait_ssh: service.wait_ssh,
                        wait_http: service.wait_http,
                        wait_timeout_secs: service.wait_timeout_secs,
                        log_mode: RunLogMode::Console,
                        log_journal_unit: None,
                        no_kvm: service.no_kvm,
                    })
                    .await?;
                    println!(
                        "service={} instance={} pid={}",
                        service_name, instance.id, instance.pid
                    );
                    if !detach {
                        follow_run_logs(&instance.id, RunLogMode::Console, None).await?;
                    }
                }
            }
            ComposeCommands::Down { file, force } => {
                let compose = load_compose_file(&file)?;
                for (service_name, service) in compose.services {
                    let instance_name = service.instance.unwrap_or(service_name);
                    stop_instance(StopOptions {
                        instance: instance_name.clone(),
                        force,
                    })
                    .await?;
                    remove_instance(RemoveOptions {
                        instance: instance_name.clone(),
                        force,
                    })
                    .await?;
                    println!("removed {instance_name}");
                }
            }
            ComposeCommands::Ps { file } => {
                let compose = load_compose_file(&file)?;
                for (service_name, service) in compose.services {
                    let instance_name = service.instance.unwrap_or(service_name.clone());
                    match inspect_instance(&instance_name).await {
                        Ok(state) => {
                            let runtime = format!("{:?}", state.status).to_lowercase();
                            println!(
                                "{service_name}\t{instance_name}\t{runtime}\tpid={}",
                                state.pid
                            );
                        }
                        Err(_) => {
                            println!("{service_name}\t{instance_name}\tnot-found");
                        }
                    }
                }
            }
        },
    }

    Ok(())
}

fn parse_port_mappings(values: &[String]) -> anyhow::Result<Vec<PortMapping>> {
    let mut out = Vec::new();
    for value in values {
        let (host, guest) = value.split_once(':').ok_or_else(|| {
            anyhow::anyhow!("invalid --publish value '{value}', expected host:guest")
        })?;
        out.push(PortMapping {
            host: host.parse()?,
            guest: guest.parse()?,
        });
    }
    Ok(out)
}

fn parse_mounts(values: &[String]) -> anyhow::Result<Vec<MountSpec>> {
    let mut out = Vec::new();
    for value in values {
        let parts: Vec<&str> = value.split(':').collect();
        if parts.len() < 2 || parts.len() > 3 {
            return Err(anyhow::anyhow!(
                "invalid --mount value '{value}', expected host:guest[:ro]"
            ));
        }
        out.push(MountSpec {
            host_path: PathBuf::from(parts[0]),
            guest_path: parts[1].to_string(),
            readonly: parts.get(2) == Some(&"ro"),
        });
    }
    Ok(out)
}

fn parse_secret_files(values: &[String]) -> anyhow::Result<Vec<SecretSpec>> {
    let mut out = Vec::new();
    for value in values {
        let (host, guest_name) = if let Some((host, guest)) = value.split_once(':') {
            (host, guest.to_string())
        } else {
            let host_path = std::path::Path::new(value);
            let guest = host_path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| anyhow::anyhow!("invalid --secret-file value '{value}'"))?
                .to_string();
            (value.as_str(), guest)
        };
        out.push(SecretSpec {
            host_path: PathBuf::from(host),
            guest_name,
        });
    }
    Ok(out)
}

fn find_rootfs_blob(dir: &std::path::Path) -> anyhow::Result<PathBuf> {
    let entries = std::fs::read_dir(dir)?;
    for entry in entries {
        let path = entry?.path();
        if path.extension().and_then(|x| x.to_str()) == Some("blob") {
            return Ok(path);
        }
    }
    Err(anyhow::anyhow!(
        "no rootfs image found in {}; expected rootfs.img or *.blob",
        dir.display()
    ))
}

fn load_compose_file(path: &std::path::Path) -> anyhow::Result<ComposeConfig> {
    let raw = std::fs::read_to_string(path)?;
    let config = toml::from_str::<ComposeConfig>(&raw)?;
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn parse_port_mappings_accepts_valid_values() {
        let mappings =
            parse_port_mappings(&["8080:80".to_string(), "8443:443".to_string()]).unwrap();
        assert_eq!(mappings.len(), 2);
        assert_eq!(mappings[0].host, 8080);
        assert_eq!(mappings[0].guest, 80);
        assert_eq!(mappings[1].host, 8443);
        assert_eq!(mappings[1].guest, 443);
    }

    #[test]
    fn parse_port_mappings_rejects_invalid_values() {
        let err = parse_port_mappings(&["8080".to_string()]).unwrap_err();
        assert!(err.to_string().contains("expected host:guest"));
    }

    #[test]
    fn parse_mounts_accepts_ro_flag() {
        let mounts = parse_mounts(&["/host/path:/guest/path:ro".to_string()]).unwrap();
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].host_path, PathBuf::from("/host/path"));
        assert_eq!(mounts[0].guest_path, "/guest/path");
        assert!(mounts[0].readonly);
    }

    #[test]
    fn parse_mounts_rejects_invalid_shape() {
        let err = parse_mounts(&["bad".to_string()]).unwrap_err();
        assert!(err.to_string().contains("expected host:guest[:ro]"));
    }

    #[test]
    fn parse_secret_files_supports_implicit_guest_name() {
        let secrets = parse_secret_files(&["/tmp/token.txt".to_string()]).unwrap();
        assert_eq!(secrets.len(), 1);
        assert_eq!(secrets[0].host_path, PathBuf::from("/tmp/token.txt"));
        assert_eq!(secrets[0].guest_name, "token.txt");
    }

    #[test]
    fn parse_secret_files_supports_explicit_guest_name() {
        let secrets = parse_secret_files(&["/tmp/token.txt:api-token".to_string()]).unwrap();
        assert_eq!(secrets.len(), 1);
        assert_eq!(secrets[0].host_path, PathBuf::from("/tmp/token.txt"));
        assert_eq!(secrets[0].guest_name, "api-token");
    }

    #[test]
    fn find_rootfs_blob_finds_blob_file() {
        let dir = tempdir().unwrap();
        let blob = dir.path().join("rootfs.blob");
        std::fs::write(&blob, b"payload").unwrap();
        let found = find_rootfs_blob(dir.path()).unwrap();
        assert_eq!(found, blob);
    }

    #[test]
    fn load_compose_file_applies_defaults() {
        let dir = tempdir().unwrap();
        let compose = dir.path().join("compose.toml");
        std::fs::write(
            &compose,
            r#"
[services.web]
rootfs = "artifacts/web.img"
"#,
        )
        .unwrap();

        let config = load_compose_file(&compose).unwrap();
        let web = config.services.get("web").unwrap();
        assert_eq!(web.memory_mib, 1024);
        assert_eq!(web.cpus, 1);
        assert_eq!(web.ssh_user, None);
        assert_eq!(web.wait_timeout_secs, 60);
    }
}
