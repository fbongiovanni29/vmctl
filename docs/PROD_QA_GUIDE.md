# Production QA Guide (CLI + Registry)

This guide is for production readiness of:

- `apps/cli` (`vmctl`)
- `apps/registry` (`microvm-registry`)

Desktop app is currently out of scope.

## Approved Baseline

These decisions are now treated as the default production target:

- Scope foundation from section 1 is accepted as-is.
- Platform support target is Linux, macOS, and Windows for CLI + registry.
- Registry topology target is stateless registry instances behind LB with external blob storage backend.
- Token lifecycle policy in section 2 is required for production rollout.

## 1) Scope Freeze Before QA

Lock these before running a production QA cycle:

- Supported OS matrix:
  - Linux: CLI + runtime + registry
  - macOS: CLI + registry (runtime via Linux VM tooling)
  - Windows: CLI + registry (runtime via WSL2 recommended)
- Storage backends in release:
  - Required: `fs`
  - Optional release profile: `s3`, `gcs`, `azblob`
- Auth modes in release:
  - Bearer token (global)
  - Scoped token file
  - JWT HS256 scopes
- Network/API compatibility:
  - OCI distribution endpoints used by current clients
  - `/v1/*` operational endpoints (`audit`, `metrics`, `discovery`)

## 2) Token Lifecycle (Required)

Use short-lived credentials and explicit rotation policy.

- Token classes:
  - CI write token: write-only scopes for publish pipeline
  - Runtime read token: read-only scopes for runtime pull paths
  - Admin token: limited use, rotate more aggressively
- Storage:
  - Keep tokens in secret manager or CI secrets, never in repo
  - Avoid plain env files on disk outside secured paths
- Rotation cadence:
  - CI write token: every 30 days
  - Runtime read token: every 60 days
  - Admin token: every 14 days
- Rotation process:
  1. Create new token with same or narrower scope.
  2. Deploy dual-token window (old + new accepted).
  3. Move clients/CI to new token.
  4. Revoke old token.
  5. Verify unauthorized access with revoked token.
- Validation checks:
  - Push fails with expired/revoked write token.
  - Pull/list/metrics fails with expired/revoked read token.
  - Scoped token cannot cross repo prefix boundaries.

## 3) Production QA Gates

Required pass gates:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo build --workspace --all-features
./scripts/qa/full-flow.sh
```

Coverage gate (recommended):

```bash
cargo llvm-cov --workspace --summary-only
```

Recommended minimum: do not ship if total line coverage regresses from current baseline in CI.

## 3.1) Command-by-Command Validation

Run these from repo root and verify each pass condition.

1. Format gate

```bash
cargo fmt --all -- --check
```

Pass if:
- Exit code is `0`
- No diff output from rustfmt

2. Lint gate

```bash
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

Pass if:
- Exit code is `0`
- Output ends without any `error:` entries

3. Test gate

```bash
cargo test --workspace --all-features
```

Pass if:
- Exit code is `0`
- Summary shows all tests passed

4. Build gate

```bash
cargo build --workspace --all-features
```

Pass if:
- Exit code is `0`
- No crate build failures in output

5. Full flow gate

```bash
./scripts/qa/full-flow.sh
```

Pass if:
- Exit code is `0`
- Script reaches `[qa] done`

6. Coverage guard

```bash
cargo llvm-cov --workspace --summary-only
```

Pass if:
- Exit code is `0`
- `TOTAL` line coverage does not regress versus previous accepted baseline

7. Registry smoke (runtime API)

```bash
cargo run -p microvm-registry
```

In another shell:

```bash
curl -i http://127.0.0.1:8080/v2/
curl -i http://127.0.0.1:8080/v1/metrics
```

Pass if:
- `/v2/` returns `200` or `401` (if auth is enabled)
- `/v1/metrics` returns `200` (or `401` with read-auth enabled)

8. Push/pull smoke

```bash
./target/debug/vmctl push --registry http://127.0.0.1:8080 --name demo/microvm --reference qa --file artifacts/microvm-dev.img --microvm-manifest artifacts/microvm-manifest.json
./target/debug/vmctl pull --registry http://127.0.0.1:8080 --name demo/microvm --reference qa --out-dir artifacts/pulled --allow-unsigned true
```

Pass if:
- Push prints manifest digest (`sha256:...`)
- Pull completes with no verification/storage error

## 4) Backup and Restore Drill (Required)

### What to Back Up

- Registry data dir: `MICROVM_REGISTRY_DATA_DIR` (default `.microvm-registry-data`)
- Registry policy and auth config:
  - `MICROVM_REGISTRY_POLICY_FILE`
  - `MICROVM_REGISTRY_AUTH_FILE`

### Backup Procedure

Run with registry in quiesced mode (or read-only window):

```bash
./scripts/ops/backup-registry.sh
```

### Restore Procedure

```bash
./scripts/ops/restore-registry.sh <STAMP>
```

Start registry with expected env and validate:

```bash
cargo run -p microvm-registry
./target/debug/vmctl list-tags --registry http://127.0.0.1:8080 --name <repo>
curl -fsS http://127.0.0.1:8080/v1/metrics
```

### Drill Frequency

- Weekly: backup integrity check (archive readable).
- Monthly: full restore drill in isolated environment.
- Quarterly: disaster drill from empty host to serving traffic.

## 5) Release and Rollback Process (Required)

### Release

1. Cut release branch from `main`.
2. Run full QA gates on Linux/macOS/Windows CI matrix.
3. Build release binaries:

```bash
cargo build --workspace --all-features --release
```

4. Smoke test artifacts:
  - `vmctl --help`
  - `microvm-registry` starts and serves `/v2/`
5. Tag release (`vX.Y.Z`) and publish artifacts + checksums.
6. Deploy canary registry.
7. Push/pull canary image and run runtime smoke checks.
8. Promote to production.

### Rollback

Rollback triggers:

- Push/pull error-rate spike
- Registry startup or storage backend health failures
- Auth bypass or policy enforcement failures

Rollback steps:

1. Stop rollout and route traffic to previous stable release.
2. Revert runtime env/config to previous known-good values.
3. Restore registry state from latest valid backup if data corruption occurred.
4. Re-run smoke:
  - `list-tags`
  - `pull`
  - `/v1/metrics`
  - `/v1/audit`
5. Capture incident notes and add regression tests before next release.

## 6) Sign-off Template

Release owner sign-off requires:

- QA gates: pass
- Backup restore drill: pass in last 30 days
- Token rotation verification: pass in last 30 days
- Rollback dry run: pass in last 30 days
- Security scan (`cargo audit`): no unaccepted critical findings
