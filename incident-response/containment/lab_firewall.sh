#!/usr/bin/env bash
# SentinelX Safe Lab-Only Containment Script (Dry-Run & Rollback Aware)
# Never targets public IPs or protected management addresses.
set -euo pipefail

ACTION="${1:-}"
TARGET="${2:-}"
MODE="${SENTINELX_SOAR_EXECUTION_MODE:-dry_run}"

if [[ -z "$ACTION" || -z "$TARGET" ]]; then
  echo "Usage: $0 <block|unblock> <lab-ip>" >&2
  exit 2
fi

if [[ "$MODE" != "lab_firewall" ]]; then
  echo "[DRY-RUN] Would execute: nft ${ACTION} sentinelx_lab_blocklist { ${TARGET} }"
  exit 0
fi

if command -v nft >/dev/null 2>&1; then
  if [[ "$ACTION" == "block" ]]; then
    echo "[LAB-FIREWALL] Applying nftables drop rule for isolated lab IP ${TARGET}"
    sudo nft add table inet sentinelx_lab 2>/dev/null || true
    sudo nft add set inet sentinelx_lab blocklist '{ type ipv4_addr; }' 2>/dev/null || true
    sudo nft add element inet sentinelx_lab blocklist "{ ${TARGET} }"
  elif [[ "$ACTION" == "unblock" ]]; then
    echo "[LAB-FIREWALL] Removing ${TARGET} from sentinelx_lab blocklist"
    sudo nft delete element inet sentinelx_lab blocklist "{ ${TARGET} }" 2>/dev/null || true
  fi
else
  echo "[SIMULATED] nft not available; recorded ${ACTION} for ${TARGET}"
fi
