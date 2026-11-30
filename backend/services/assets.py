"""Asset discovery, inventory management, and lab network boundary enforcement."""

from __future__ import annotations

import ipaddress
import platform
import shutil
import socket
import subprocess
import uuid
from typing import Any

import psutil

from backend.config import Settings
from backend.database.db import DatabaseManager
from backend.database.models import AssetRecord, AssetUpsert, SecurityEvent, utc_now_iso


DEFAULT_LAB_ASSETS: list[dict[str, Any]] = [
    {
        "hostname": "fedora-soc-host",
        "ip_address": "10.10.10.10",
        "mac_address": "52:54:00:10:10:10",
        "os_type": f"Linux ({platform.system()} {platform.release()})",
        "role": "soc-server",
        "criticality": 2.8,
        "open_ports": [8000, 5173, 1514, 1515],
        "services": ["sentinelx-api", "sentinelx-ui", "wazuh-manager"],
        "status": "online",
        "is_authorized": True,
        "metadata": {"environment": "primary-fedora-host"},
    },
    {
        "hostname": "sentinel-linux-01",
        "ip_address": "10.10.10.20",
        "mac_address": "52:54:00:10:10:20",
        "os_type": "Ubuntu 24.04 LTS",
        "role": "linux-endpoint",
        "criticality": 2.0,
        "open_ports": [22, 80, 443],
        "services": ["sshd", "nginx", "wazuh-agent", "auditd"],
        "status": "online",
        "is_authorized": True,
        "metadata": {"environment": "isolated-lab"},
    },
    {
        "hostname": "sentinel-win-01",
        "ip_address": "10.10.10.30",
        "mac_address": "52:54:00:10:10:30",
        "os_type": "Windows 11 / Server Lab",
        "role": "windows-endpoint",
        "criticality": 2.2,
        "open_ports": [135, 445, 3389, 5985],
        "services": ["sysmon", "wazuh-agent", "winrm"],
        "status": "online",
        "is_authorized": True,
        "metadata": {"environment": "isolated-lab"},
    },
    {
        "hostname": "sentinel-attacker",
        "ip_address": "10.10.10.40",
        "mac_address": "52:54:00:84:c6:ee",
        "os_type": "Kali Linux 2026.2",
        "role": "simulation-host",
        "criticality": 1.0,
        "open_ports": [22],
        "services": ["nmap", "simulation-runner"],
        "status": "online",
        "is_authorized": True,
        "metadata": {"vm_name": "boxes-unknown-2", "bridge": "virbr0"},
    },
]


class AssetService:
    """Tracks known lab assets, local host telemetry, and unauthorized device detection."""

    def __init__(self, db: DatabaseManager, settings: Settings) -> None:
        self.db = db
        self.settings = settings
        self.seed_default_assets()

    def seed_default_assets(self) -> None:
        row = self.db.fetch_one("SELECT COUNT(*) AS cnt FROM assets")
        if row and int(row["cnt"]) > 0:
            return
        for item in DEFAULT_LAB_ASSETS:
            self.upsert_asset(AssetUpsert.model_validate(item))

    @staticmethod
    def _row_to_asset(row: dict[str, Any]) -> AssetRecord:
        return AssetRecord(
            asset_id=row["asset_id"],
            hostname=row["hostname"],
            ip_address=row["ip_address"],
            mac_address=row["mac_address"],
            os_type=row["os_type"],
            role=row["role"],
            criticality=float(row["criticality"]),
            open_ports=DatabaseManager.loads(row["open_ports_json"], []),
            services=DatabaseManager.loads(row["services_json"], []),
            status=row["status"],
            is_authorized=bool(row["is_authorized"]),
            metadata=DatabaseManager.loads(row["metadata_json"], {}),
            first_seen=row["first_seen"],
            last_seen=row["last_seen"],
        )

    def upsert_asset(self, data: AssetUpsert) -> tuple[AssetRecord, bool]:
        """Insert or update an asset; returns (record, is_newly_discovered)."""
        now_iso = utc_now_iso()
        existing = self.db.fetch_one(
            "SELECT * FROM assets WHERE hostname = ?", (data.hostname,)
        )
        if existing:
            asset_id = existing["asset_id"]
            first_seen = existing["first_seen"]
            is_new = False
            # Preserve isolation state unless explicitly updated
            merged_ports = sorted(
                set(DatabaseManager.loads(existing["open_ports_json"], [])) | set(data.open_ports)
            )
            merged_services = sorted(
                set(DatabaseManager.loads(existing["services_json"], [])) | set(data.services)
            )
        else:
            asset_id = f"sx-ast-{uuid.uuid4().hex[:8]}"
            first_seen = now_iso
            is_new = True
            merged_ports = sorted(set(data.open_ports))
            merged_services = sorted(set(data.services))

        self.db.execute(
            """
            INSERT INTO assets (
                asset_id, hostname, ip_address, mac_address, os_type, role, criticality,
                open_ports_json, services_json, status, is_authorized, metadata_json,
                first_seen, last_seen
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(hostname) DO UPDATE SET
                ip_address=excluded.ip_address,
                mac_address=COALESCE(excluded.mac_address, assets.mac_address),
                os_type=excluded.os_type,
                role=excluded.role,
                criticality=excluded.criticality,
                open_ports_json=excluded.open_ports_json,
                services_json=excluded.services_json,
                status=excluded.status,
                is_authorized=excluded.is_authorized,
                metadata_json=excluded.metadata_json,
                last_seen=excluded.last_seen
            """,
            (
                asset_id,
                data.hostname,
                data.ip_address,
                data.mac_address,
                data.os_type,
                data.role,
                float(data.criticality),
                DatabaseManager.dumps(merged_ports),
                DatabaseManager.dumps(merged_services),
                data.status,
                1 if data.is_authorized else 0,
                DatabaseManager.dumps(data.metadata),
                first_seen,
                now_iso,
            ),
        )
        row = self.db.fetch_one("SELECT * FROM assets WHERE asset_id = ?", (asset_id,))
        assert row is not None
        return self._row_to_asset(row), is_new

    def list_assets(self) -> list[AssetRecord]:
        rows = self.db.fetch_all("SELECT * FROM assets ORDER BY criticality DESC, hostname ASC")
        return [self._row_to_asset(r) for r in rows]

    def get_by_hostname(self, hostname: str) -> AssetRecord | None:
        row = self.db.fetch_one("SELECT * FROM assets WHERE hostname = ?", (hostname,))
        return self._row_to_asset(row) if row else None

    def set_host_status(self, hostname: str, status: str) -> AssetRecord | None:
        existing = self.get_by_hostname(hostname)
        if not existing:
            return None
        self.db.execute(
            "UPDATE assets SET status = ?, last_seen = ? WHERE hostname = ?",
            (status, utc_now_iso(), hostname),
        )
        return self.get_by_hostname(hostname)

    def touch_from_event(self, event: SecurityEvent) -> AssetRecord:
        existing = self.get_by_hostname(event.host)
        if existing:
            ports = list(existing.open_ports)
            if event.dest_port and event.dest_port not in ports and len(ports) < 64:
                ports.append(event.dest_port)
            self.db.execute(
                "UPDATE assets SET last_seen = ?, open_ports_json = ? WHERE hostname = ?",
                (utc_now_iso(), DatabaseManager.dumps(sorted(set(ports))), event.host),
            )
            updated = self.get_by_hostname(event.host)
            assert updated is not None
            return updated

        rec, _ = self.upsert_asset(
            AssetUpsert(
                hostname=event.host,
                ip_address=event.dest_ip or event.source_ip or "10.10.10.99",
                os_type="Linux" if "win" not in event.host.lower() else "Windows",
                role="discovered-endpoint",
                criticality=1.5,
                open_ports=[event.dest_port] if event.dest_port else [],
                status="unknown",
                is_authorized=False,
                metadata={"auto_discovered_from_event": event.event_id},
            )
        )
        return rec

    def get_max_criticality(self, hostnames: list[str]) -> float:
        if not hostnames:
            return 1.5
        crits = []
        for h in hostnames:
            asset = self.get_by_hostname(h)
            if asset:
                crits.append(asset.criticality)
        return max(crits) if crits else 1.5

    def discover_local_and_lab(self, subnet_cidr: str = "127.0.0.1/32", use_nmap: bool = False) -> dict[str, Any]:
        """Inspect local listening sockets, ARP table, and optionally scan authorized lab CIDR."""
        # Validate subnet strictly within allowed lab CIDRs
        try:
            net = ipaddress.ip_network(subnet_cidr, strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid CIDR: {subnet_cidr}") from exc

        if not self.settings.is_ip_in_lab_scope(str(net.network_address)):
            raise PermissionError(
                f"Subnet {subnet_cidr} is outside allowed isolated lab CIDRs: {self.settings.allowed_lab_cidrs}"
            )

        listening_ports: set[int] = set()
        try:
            for conn in psutil.net_connections(kind="inet"):
                if conn.status == "LISTEN" and conn.laddr:
                    listening_ports.add(int(conn.laddr.port))
        except (psutil.AccessDenied, OSError):
            pass

        local_hostname = socket.gethostname() or "fedora-soc-host"
        # Update local host record with real listening ports & OS info
        self.upsert_asset(
            AssetUpsert(
                hostname="fedora-soc-host",
                ip_address="10.10.10.10",
                os_type=f"Fedora Linux ({platform.release()})",
                role="soc-server",
                criticality=2.8,
                open_ports=sorted(listening_ports)[:40] or [8000, 5173],
                services=["sentinelx-api", "sentinelx-ui", "python3"],
                status="online",
                is_authorized=True,
                metadata={
                    "real_hostname": local_hostname,
                    "cpu_count": psutil.cpu_count(logical=True),
                    "memory_total_gb": round(psutil.virtual_memory().total / (1024**3), 2),
                },
            )
        )

        arp_neighbors: list[dict[str, str]] = []
        arp_path = "/proc/net/arp"
        try:
            with open(arp_path, "r", encoding="utf-8") as fh:
                lines = fh.read().splitlines()[1:]
            for line in lines:
                parts = line.split()
                if len(parts) >= 6:
                    arp_neighbors.append(
                        {"ip_address": parts[0], "mac_address": parts[3], "interface": parts[5]}
                    )
        except OSError:
            pass

        nmap_hosts: list[str] = []
        if use_nmap and shutil.which("nmap") and net.num_addresses <= 256:
            try:
                proc = subprocess.run(
                    ["nmap", "-sn", "-n", str(net)],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                for line in proc.stdout.splitlines():
                    if "Nmap scan report for" in line:
                        nmap_hosts.append(line.split()[-1].strip("()"))
            except (subprocess.SubprocessError, OSError):
                pass

        return {
            "subnet_cidr": str(net),
            "local_hostname": local_hostname,
            "local_listening_ports": sorted(listening_ports),
            "arp_neighbors": arp_neighbors,
            "nmap_discovered_hosts": nmap_hosts,
            "total_assets": len(self.list_assets()),
        }
