#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "usage: $0 <stamp> [backup_dir]"
  exit 1
fi

STAMP="$1"
BACKUP_DIR="${2:-${BACKUP_OUT_DIR:-backups}}"

restore_if_exists() {
  local archive="$1"
  if [[ -f "${archive}" ]]; then
    tar -C . -xzf "${archive}"
    echo "restored ${archive}"
  else
    echo "skip missing ${archive}"
  fi
}

restore_if_exists "${BACKUP_DIR}/registry-data-${STAMP}.tgz"
restore_if_exists "${BACKUP_DIR}/registry-config-${STAMP}.tgz"
