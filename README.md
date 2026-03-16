# vmctl

Virtual machines with a Docker-like CLI. Boot in seconds, isolate with microVMs, distribute through a built-in registry.

> **Status:** Early-stage and experimental. APIs, CLI flags, and storage formats may change without notice. Not yet recommended for production use.

### Why not just containers?

Containers share the host kernel. That's fine until it isn't:

- **AI coding agents** (Claude Code, Codex, etc.) execute arbitrary code your users write. A container escape gives them your host. A microVM gives them nothing — each workload runs on its own kernel behind a hardware virtualization boundary.
- **Untrusted builds** — `docker build` runs arbitrary `RUN` instructions inside a shared kernel. MicroVMs let you run builds, CI jobs, or package installs with real isolation, not just namespace separation.
- **Multi-tenant workloads** — if you're running other people's code (serverless functions, plugin systems, student submissions, browser-based IDEs), microVMs give you per-tenant isolation without the overhead of full VMs.
- **Reproducible dev environments** — Packer builds + cloud-init produce identical, bootable images every time. Push them to a registry, pull on any machine, boot in seconds.

### What you get

- **`vmctl`** — a single binary to build, push, pull, run, exec, snapshot, and compose microVM stacks
- **`microvm-registry`** — an OCI-compatible image registry with pluggable storage (filesystem, S3, GCS, Azure Blob), auth, signing, quotas, and federated discovery
- **No daemon** — no background service to manage. Run a VM, get a PID. Stop the PID, the VM is gone.
- **Cloud-init support** — inject SSH keys, install packages, mount secrets, configure networking on first boot
- **Compose stacks** — define multi-VM topologies in a TOML file, bring them up/down together

### Compatibility matrix

| Feature | QEMU | Firecracker | vfkit |
|---|---|---|---|
| **Status** | Tested | Tested | Untested (no Mac hardware) |
| **Platforms** | Linux, macOS, Windows (WSL2) | Linux only (KVM required) | macOS only (13+) |
| **Boot mode** | Disk or direct kernel | Direct kernel only (`--kernel` required) | Disk (UEFI) or direct kernel |
| **Cloud-init** | Yes | No — bake config into image | Yes |
| **Host mounts** | Yes (9p/virtfs) | No | Yes (virtio-fs) |
| **Secret mounts** | Yes (9p) | No | Yes (virtio-fs) |
| **Port forwarding** | Yes (user-mode net) | Tap device + iptables | Yes (NAT) |
| **Graceful stop** | QMP socket | API socket (SendCtrlAltDel) | REST API |
| **Boot time** | ~2-5s | ~200ms | ~1-2s (estimated) |
| **Isolation** | Process + optional KVM | Hardware (KVM, jailer available) | Hypervisor.framework |
| **Best for** | Development, compatibility | Production AI sandboxes, serverless | macOS-native dev environments |

### Project layout

- `apps/cli` — CLI
- `apps/registry` — microVM registry
- `crates/` — shared Rust libraries

## Workspace

This repo uses a Rust workspace defined in `Cargo.toml`.

> **Development:** examples below use `vmctl` assuming it is on your `$PATH`.
> When building from source, substitute `./target/debug/vmctl` (or `./target/release/vmctl` for release builds).

## Registry runtime

`apps/registry` supports runtime config:

- `MICROVM_STORAGE_MODE=auto|fs|memory|s3|gcs|azblob` (default: `auto`)
- `MICROVM_REGISTRY_DATA_DIR=.microvm-registry-data` (filesystem fallback)
- `MICROVM_S3_BUCKET=<bucket>` enables object storage in `s3` mode or in `auto` mode when set
- `MICROVM_S3_REGION=<region>` optional region for S3-compatible providers
- `MICROVM_S3_ENDPOINT=https://...` optional endpoint for S3-compatible providers (MinIO/Ceph/R2/etc.)
- `MICROVM_S3_ACCESS_KEY_ID=<access_key>` optional explicit credentials
- `MICROVM_S3_SECRET_ACCESS_KEY=<secret_key>` optional explicit credentials
- `MICROVM_S3_PREFIX=<path-prefix>` optional key prefix under the bucket
- `MICROVM_GCS_BUCKET=<bucket>` enables GCS backend in `gcs` mode or in `auto` mode when set (requires compile feature `microvm-storage/gcs`)
- `MICROVM_GCS_ENDPOINT=https://storage.googleapis.com` optional GCS endpoint override
- `MICROVM_GCS_CREDENTIAL=<base64-service-account-json>` optional inline credential
- `MICROVM_GCS_CREDENTIAL_PATH=<path-to-service-account-json>` optional credential file path
- `MICROVM_GCS_PREFIX=<path-prefix>` optional key prefix
- `MICROVM_AZBLOB_CONTAINER=<container>` enables Azure Blob backend in `azblob` mode or in `auto` mode when set
- `MICROVM_AZBLOB_ENDPOINT=https://<account>.blob.core.windows.net` required for Azure Blob
- `MICROVM_AZBLOB_ACCOUNT_NAME=<account-name>` optional explicit account name
- `MICROVM_AZBLOB_ACCOUNT_KEY=<account-key>` optional explicit account key
- `MICROVM_AZBLOB_PREFIX=<path-prefix>` optional key prefix
- `MICROVM_REGISTRY_WRITE_TOKEN=<token>` to require `Authorization: Bearer <token>` for pushes
- `MICROVM_REGISTRY_READ_TOKEN=<token>` to require bearer auth for pulls/reads
- `MICROVM_REGISTRY_POLICY_FILE=examples/trust/registry-policy.toml` for per-repository signature policy
- `MICROVM_REGISTRY_AUTH_FILE=examples/trust/registry-auth.toml` for scoped read/write tokens
- `MICROVM_REGISTRY_AUDIT_LOG=.microvm-registry-data/audit.jsonl` to persist request audit events
- `MICROVM_REGISTRY_DISCOVERY_PEERS=http://registry-a:8080,http://registry-b:8080` for federated discovery
- `MICROVM_REGISTRY_MIRROR_TARGETS=http://mirror-a:8080,http://mirror-b:8080` to replicate pushed images
- `MICROVM_REGISTRY_MIRROR_AUTH_TOKEN=<token>` optional bearer for mirror pushes
- `MICROVM_REGISTRY_JWT_HS256_SECRET=<secret>` enables JWT bearer auth (`registry:read|write` and `repo:<prefix>:read|write` scopes)
- `MICROVM_REGISTRY_JWT_ISSUER=<issuer>` optional JWT issuer check
- `MICROVM_REGISTRY_JWT_AUDIENCE=<aud>` optional JWT audience check
- `MICROVM_REGISTRY_STORAGE_QUOTA=10GB` optional cap on total stored bytes (e.g., `500MB`, `2GB`); writes exceeding the quota are rejected with HTTP 507
- `MICROVM_REGISTRY_ADDR=127.0.0.1:8080`
- `MICROVM_REGISTRY_MAX_BODY_BYTES=1073741824` request body cap for uploads (default: 1 GiB)
- Note: cloud object backends are opt-in at compile-time (`microvm-storage/s3`, `microvm-storage/azblob`, `microvm-storage/gcs`) for smaller default attack surface.

## CLI commands

- `push` / `pull` / `list-tags` / `keygen` / `build`
- `run` / `exec` / `ps` / `stop` / `rm` / `logs` / `inspect` / `events` / `snapshot` / `prune` / `du` (daemonless local runtime)
- `images-ls` / `images-rm` / `images-prune` / `images-du` (local pulled image cache lifecycle)
- `registry doctor` validates object-store env and connectivity before starting registry
- `compose up|down|ps --file <stack.toml>` runs multi-service local microvm stacks
- `push` requires `--microvm-manifest <path>` (`microvm-manifest.json` spec v1 is validated)
- Optional signing: `push --sign-key ...`
- Optional one-off verification: `pull --verify-key ...`
- Optional keyring policy: `pull --trust-policy examples/trust/trusted_keys.toml`
- Optional pull enforcement: `pull --require-signature` or explicit unsigned allowance `--allow-unsigned true`
- Optional auth token for protected registry writes: `--auth-token ...`
- Runtime state is persisted in `$MICROVM_STATE_DIR` (or `~/.microvm`) under `instances/` and `logs/`
- `run --backend qemu|firecracker|vfkit` selects the hypervisor (default: `qemu`)
- QEMU backend requires `qemu-system-x86_64` unless you pass `run --hypervisor-bin <path>`
- Firecracker backend requires `firecracker` (Linux only, sub-second boot, minimal attack surface)
- vfkit backend requires `vfkit` (macOS only, uses Apple Virtualization.framework) — **untested, built without Mac hardware**
- `exec` uses SSH and requires `run --ssh-port <port>` plus an image/guest configured for SSH
- `exec` with no command opens an interactive shell (TTY allocated); with a command it runs non-interactively
- Packer bootable flow requires `curl` and `qemu-img`
- `run` supports direct registry boot: `--from-registry --name --reference`
- `run` supports port maps with `-p host:guest`
- `run` supports host mounts with `--mount /host/path:/guest/path[:ro]` (QEMU virtfs/9p)
- `run` supports cloud-init seed generation with `--cloud-init-user-data` and `--cloud-init-meta-data`
- `run` supports readiness checks: `--wait-ssh`, `--wait-http <url>`, `--wait-timeout-secs <n>`
- `run` supports log modes: `--log-mode console|journal|both` with optional `--log-unit <systemd-unit>`
- `run` supports staged secret mounts with `--secret-file host_path[:guest_file_name]` (mounted as read-only `secrets` 9p share)

## Packer-first Flow

```bash
vmctl build \
  --template examples/packer/microvm-local.pkr.hcl \
  --var-file examples/packer/dev.pkrvars.hcl \
  --artifact artifacts/microvm-dev.img \
  --microvm-manifest artifacts/microvm-manifest.json

vmctl push \
  --registry http://127.0.0.1:8080 \
  --name demo/microvm \
  --reference dev \
  --file artifacts/microvm-dev.img \
  --microvm-manifest artifacts/microvm-manifest.json

vmctl pull \
  --registry http://127.0.0.1:8080 \
  --name demo/microvm \
  --reference dev \
  --out-dir artifacts/pulled \
  --allow-unsigned true
```

Registry microvm image metadata and logs:

- `GET /v1/images/{name}/{reference}`
- `GET /v1/images/{name}/{reference}/logs`
- `GET /v1/audit?lines=200` (read-auth protected when auth is configured)
- `GET /v1/metrics` (JSON, read-auth protected when auth is configured)
- `GET /metrics` (Prometheus text, read-auth protected when auth is configured)
- `GET /v1/discovery/images?q=term&include_peers=true` (federated discovery index, read-auth protected when auth is configured)
- `GET /ui` lightweight web explorer (read-auth protected when auth is configured)

Private remote object storage over HTTPS example:

```bash
cargo build --workspace --features microvm-storage/s3
export MICROVM_STORAGE_MODE=s3
export MICROVM_S3_BUCKET=microvm-registry
export MICROVM_S3_REGION=us-east-1
export MICROVM_S3_ENDPOINT=https://s3.us-east-1.amazonaws.com
export MICROVM_S3_ACCESS_KEY_ID=...
export MICROVM_S3_SECRET_ACCESS_KEY=...
cargo run -p microvm-registry
```

Validate registry/object-store wiring before startup:

```bash
MICROVM_STORAGE_MODE=s3 \
MICROVM_S3_BUCKET=microvm-registry \
MICROVM_S3_ENDPOINT=https://s3.us-east-1.amazonaws.com \
vmctl registry doctor --registry http://127.0.0.1:8080
```

GCS backend example:

```bash
cargo build --workspace --features microvm-storage/gcs
export MICROVM_STORAGE_MODE=gcs
export MICROVM_GCS_BUCKET=microvm-registry
export MICROVM_GCS_CREDENTIAL_PATH=/path/to/service-account.json
export MICROVM_GCS_PREFIX=microvms
cargo run -p microvm-registry
```

Compose stack example (`stack.microvm.toml`):

```toml
[services.web]
instance = "web-vm"
rootfs = "artifacts/webvm-dev.img"
ssh_port = 2222
publish = ["8080:80"]
wait_http = ["http://127.0.0.1:8080"]

[services.worker]
instance = "worker-vm"
rootfs = "artifacts/microvm-dev.img"
```

```bash
vmctl compose up --file stack.microvm.toml -d
vmctl compose ps --file stack.microvm.toml
vmctl compose down --file stack.microvm.toml
```

Azure Blob backend example:

```bash
cargo build --workspace --features microvm-storage/azblob
export MICROVM_STORAGE_MODE=azblob
export MICROVM_AZBLOB_CONTAINER=microvm-registry
export MICROVM_AZBLOB_ENDPOINT=https://<account>.blob.core.windows.net
export MICROVM_AZBLOB_ACCOUNT_NAME=<account>
export MICROVM_AZBLOB_ACCOUNT_KEY=<key>
export MICROVM_AZBLOB_PREFIX=microvms
cargo run -p microvm-registry
```

Runtime example:

```bash
vmctl run \
  --instance dev-vm \
  --rootfs artifacts/microvm-dev.img \
  --ssh-port 2222 \
  --wait-ssh \
  --wait-http http://127.0.0.1:8080 \
  --wait-timeout-secs 90 \
  --log-mode console \
  -p 8080:80 \
  --mount "$PWD/artifacts:/mnt/artifacts:ro" \
  --secret-file "$HOME/.aws/credentials:aws_credentials"

vmctl ps
vmctl logs --instance dev-vm --lines 200
vmctl exec --instance dev-vm            # interactive shell
vmctl exec --instance dev-vm uname -a   # run a command
vmctl inspect --instance dev-vm
vmctl events --lines 50
vmctl snapshot --instance dev-vm --stop
vmctl du
vmctl prune
vmctl images-ls
vmctl images-du
vmctl images-rm --name demo/microvm --reference dev
vmctl images-prune
vmctl stop --instance dev-vm
vmctl rm --instance dev-vm
```

Run directly from registry:

```bash
vmctl run \
  --instance pulled-vm \
  --from-registry http://127.0.0.1:8080 \
  --name demo/microvm \
  --reference dev \
  --pull-dir artifacts/pulled-run \
  --ssh-port 2222
```

Boot a port-forwarded web VM example:

```bash
vmctl build \
  --template examples/packer/webvm-local.pkr.hcl \
  --var-file examples/packer/webvm-dev.pkrvars.hcl \
  --artifact artifacts/webvm-dev.img \
  --microvm-manifest artifacts/webvm-manifest.json

vmctl run \
  --instance webvm-dev \
  --rootfs artifacts/webvm-dev.img \
  --ssh-port 2222 \
  --ssh-user ubuntu \
  --ssh-key ~/.ssh/id_ed25519 \
  --ssh-pub-key ~/.ssh/id_ed25519.pub \
  -p 8080:80 \
  --cloud-init-user-data examples/cloud-init/web-user-data.yaml \
  --cloud-init-meta-data examples/cloud-init/web-meta-data.yaml

curl -s http://127.0.0.1:8080
```

The `REPLACE_WITH_YOUR_PUBLIC_KEY` placeholder is auto-rendered at runtime when
you pass `--ssh-pub-key` (or when a matching `<ssh-key>.pub` exists).

Registry scoped write auth:

- Set `MICROVM_REGISTRY_AUTH_FILE=examples/trust/registry-auth.toml`
- Keep optional full-write token with `MICROVM_REGISTRY_WRITE_TOKEN=<token>`

Desktop app status:

- `apps/desktop` has been removed for now; the product is currently CLI + registry focused.
- If desktop returns later, it should wrap the same CLI/runtime flows instead of duplicating control planes.

## Hypervisor backends

### QEMU (default, all platforms)

```bash
# Ubuntu/Debian
sudo apt install qemu-system-x86 cloud-image-utils

# macOS
brew install qemu

# Arch
sudo pacman -S qemu-full
```

### Firecracker (Linux only)

Recommended for production AI sandboxes — sub-second boot, minimal attack surface, same isolation that powers AWS Lambda.

```bash
# Download the latest release
ARCH=$(uname -m)
release_url="https://github.com/firecracker-microvm/firecracker/releases"
latest=$(basename $(curl -fsSLI -o /dev/null -w %{url_effective} ${release_url}/latest))
curl -L ${release_url}/download/${latest}/firecracker-${latest}-${ARCH}.tgz | tar -xz

# Install
sudo install -o root -g root -m 0755 release-${latest}-${ARCH}/firecracker-${latest}-${ARCH} /usr/local/bin/firecracker

# Verify
firecracker --version
```

Firecracker requires:
- Linux with KVM (`/dev/kvm` must exist)
- Direct kernel boot (`--kernel` is required)
- No cloud-init, 9p mounts, or secret-file support — bake everything into the image at build time
- A tap device + iptables for networking (`MICROVM_FC_TAP_DEVICE=<tap-name>`)

### vfkit (macOS only)

> **Note:** This backend was built without access to macOS hardware and has not been tested yet.

```bash
brew install vfkit
```

Uses Apple's Virtualization.framework for near-native performance on Apple Silicon.

## QA and CI

- Local:
  - `cargo fmt --all`
  - `cargo clippy --workspace --all-targets --all-features -- -D warnings`
  - `cargo test --workspace --all-features`
  - `cargo build --workspace --all-features`
- GitHub Actions matrix (`.github/workflows/ci.yml`) runs on Linux/macOS/Windows.
- Additional full-flow QA script: `scripts/qa/full-flow.sh` (Linux/macOS shell environments).

Windows note:

- Runtime commands (`run`, `exec`, `logs`) are intended to run inside Linux-compatible environments (WSL2 recommended).
- Registry/CLI image commands work natively on Windows, but QEMU/cloud-init tooling is easiest through WSL2.

Production readiness guide:

- `docs/PROD_QA_GUIDE.md` covers scope freeze, token lifecycle, backup/restore drills, release, and rollback.
- `docs/qa-site/index.html` is an interactive static QA checklist site for release go/no-go.
- `scripts/ops/backup-registry.sh` and `scripts/ops/restore-registry.sh` provide backup/restore helpers used by the guide.
