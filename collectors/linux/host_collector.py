"""Real Linux Host Telemetry & File Integrity Monitoring (FIM) Collector for Fedora/Linux."""

from __future__ import annotations

import hashlib
import os
import re
import socket
import subprocess
from pathlib import Path
from typing import Any

import psutil

from backend.database.db import DatabaseManager
from backend.database.models import utc_now_iso

SSH_FAIL_RE = re.compile(
    r"Failed\s+(?:password|publickey)\s+for\s+(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)\s+port\s+(?P<port>\d+)"
)
SSH_ACCEPT_RE = re.compile(
    r"Accepted\s+\S+\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)\s+port\s+(?P<port>\d+)"
)


def sha256_path(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class LinuxHostCollector:
    """Collects live Fedora/Linux host telemetry, FIM diffs, and SSH journald events."""

    def __init__(self, db: DatabaseManager, watch_dir: str | Path | None = None) -> None:
        self.db = db
        self.hostname = socket.gethostname() or "fedora-soc-host"
        self.watch_dir = Path(watch_dir) if watch_dir else Path("/tmp/sentinelx_fim_watch")

    def collect_host_metrics(self) -> dict[str, Any]:
        vm = psutil.virtual_memory()
        disk = psutil.disk_usage("/")
        ports: list[int] = []
        try:
            for conn in psutil.net_connections(kind="inet"):
                if conn.status == "LISTEN" and conn.laddr:
                    ports.append(int(conn.laddr.port))
        except (psutil.AccessDenied, OSError):
            pass

        return {
            "hostname": self.hostname,
            "cpu_percent": psutil.cpu_percent(interval=0.1),
            "cpu_count": psutil.cpu_count(logical=True),
            "memory_percent": vm.percent,
            "memory_used_gb": round(vm.used / (1024**3), 2),
            "memory_total_gb": round(vm.total / (1024**3), 2),
            "disk_percent": disk.percent,
            "disk_free_gb": round(disk.free / (1024**3), 2),
            "listening_ports": sorted(set(ports)),
            "process_count": len(psutil.pids()),
            "timestamp": utc_now_iso(),
        }

    def scan_fim_directory(self, directory: str | Path | None = None) -> list[dict[str, Any]]:
        """Compute SHA-256 hashes for monitored files and emit FIM events for modifications/deletions."""
        target_dir = Path(directory) if directory else self.watch_dir
        target_dir.mkdir(parents=True, exist_ok=True)

        # Ensure a sentinel protected baseline file exists for lab demonstration
        baseline_file = target_dir / "sentinel_protected.conf"
        if not baseline_file.exists() and len(list(target_dir.iterdir())) == 0:
            baseline_file.write_text(
                "# SentinelX Monitored Configuration Baseline\nmode=enforcing\nlab_isolation=true\n",
                encoding="utf-8",
            )

        now_iso = utc_now_iso()
        events: list[dict[str, Any]] = []
        current_files: dict[str, Path] = {}
        for p in sorted(target_dir.rglob("*")):
            if p.is_file():
                current_files[str(p)] = p

        prefix = str(target_dir)
        stored_rows = self.db.fetch_all(
            "SELECT * FROM fim_baselines WHERE file_path LIKE ?", (f"{prefix}%",)
        )
        stored_map = {r["file_path"]: r for r in stored_rows}

        for fpath_str, p in current_files.items():
            digest = sha256_path(p)
            stat = p.stat()
            prev = stored_map.get(fpath_str)
            if prev is None:
                self.db.execute(
                    """
                    INSERT INTO fim_baselines (file_path, sha256_hash, size_bytes, mtime, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (fpath_str, digest, stat.st_size, stat.st_mtime, now_iso),
                )
            elif prev["sha256_hash"] != digest:
                events.append(
                    {
                        "source": "fim",
                        "host": "fedora-soc-host",
                        "event_type": "file_integrity_violation",
                        "file_path": fpath_str,
                        "file_hash": digest,
                        "severity": 8,
                        "raw_log": (
                            f"FIM hash mismatch on {fpath_str}: "
                            f"before={prev['sha256_hash'][:16]} after={digest[:16]}"
                        ),
                        "metadata": {
                            "previous_sha256": prev["sha256_hash"],
                            "current_sha256": digest,
                            "size_before": prev["size_bytes"],
                            "size_after": stat.st_size,
                        },
                    }
                )
                self.db.execute(
                    """
                    UPDATE fim_baselines SET sha256_hash = ?, size_bytes = ?, mtime = ?, updated_at = ?
                    WHERE file_path = ?
                    """,
                    (digest, stat.st_size, stat.st_mtime, now_iso, fpath_str),
                )

        # Detect deletions of previously baselined files
        for old_path, prev in stored_map.items():
            if old_path not in current_files:
                events.append(
                    {
                        "source": "fim",
                        "host": "fedora-soc-host",
                        "event_type": "fim_deleted",
                        "file_path": old_path,
                        "severity": 8,
                        "raw_log": f"FIM monitored file deleted: {old_path} (last sha256={prev['sha256_hash'][:16]})",
                        "metadata": {"previous_sha256": prev["sha256_hash"]},
                    }
                )
                self.db.execute("DELETE FROM fim_baselines WHERE file_path = ?", (old_path,))

        return events

    def collect_sshd_journal(self, max_lines: int = 50) -> list[dict[str, Any]]:
        """Safely read recent sshd messages from systemd journald (non-root compatible)."""
        events: list[dict[str, Any]] = []
        try:
            proc = subprocess.run(
                ["journalctl", "-u", "sshd", "-n", str(max_lines), "--no-pager", "-o", "short-iso"],
                capture_output=True,
                text=True,
                timeout=4,
                check=False,
            )
            if proc.returncode != 0:
                return events
            for line in proc.stdout.splitlines():
                m_fail = SSH_FAIL_RE.search(line)
                if m_fail:
                    events.append(
                        {
                            "source": "linux_audit",
                            "host": "fedora-soc-host",
                            "source_ip": m_fail.group("ip"),
                            "username": m_fail.group("user"),
                            "dest_port": int(m_fail.group("port")),
                            "event_type": "authentication_failure",
                            "severity": 6,
                            "raw_log": line,
                        }
                    )
                    continue
                m_acc = SSH_ACCEPT_RE.search(line)
                if m_acc:
                    events.append(
                        {
                            "source": "linux_audit",
                            "host": "fedora-soc-host",
                            "source_ip": m_acc.group("ip"),
                            "username": m_acc.group("user"),
                            "dest_port": int(m_acc.group("port")),
                            "event_type": "authentication_success",
                            "severity": 4,
                            "raw_log": line,
                        }
                    )
        except (subprocess.SubprocessError, OSError):
            pass
        return events
