#!/usr/bin/env bash
set -euo pipefail

STAMP="${1:-$(date +%Y%m%d-%H%M%S)}"
OUT_DIR="${BACKUP_OUT_DIR:-backups}"
REGISTRY_DATA_DIR="${MICROVM_REGISTRY_DATA_DIR:-.microvm-registry-data}"
POLICY_FILE="${MICROVM_REGISTRY_POLICY_FILE:-examples/trust/registry-policy.toml}"
AUTH_FILE="${MICROVM_REGISTRY_AUTH_FILE:-examples/trust/registry-auth.toml}"

mkdir -p "${OUT_DIR}"

if [[ -d "${REGISTRY_DATA_DIR}" ]]; then
  tar -C . -czf "${OUT_DIR}/registry-data-${STAMP}.tgz" "${REGISTRY_DATA_DIR}"
  echo "created ${OUT_DIR}/registry-data-${STAMP}.tgz"
else
  echo "skip missing ${REGISTRY_DATA_DIR}"
fi

CONFIG_FILES=()
if [[ -f "${POLICY_FILE}" ]]; then
  CONFIG_FILES+=("${POLICY_FILE}")
fi
if [[ -f "${AUTH_FILE}" ]]; then
  CONFIG_FILES+=("${AUTH_FILE}")
fi
if [[ ${#CONFIG_FILES[@]} -gt 0 ]]; then
  tar -C . -czf "${OUT_DIR}/registry-config-${STAMP}.tgz" "${CONFIG_FILES[@]}"
  echo "created ${OUT_DIR}/registry-config-${STAMP}.tgz"
else
  echo "skip missing policy/auth files"
fi
