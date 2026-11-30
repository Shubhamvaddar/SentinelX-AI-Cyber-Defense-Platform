"""Thread-safe SQLite database manager for SentinelX."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator


SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    source TEXT NOT NULL,
    host TEXT NOT NULL,
    source_ip TEXT,
    dest_ip TEXT,
    dest_port INTEGER,
    protocol TEXT,
    username TEXT,
    process_name TEXT,
    parent_process TEXT,
    command_line TEXT,
    file_path TEXT,
    file_hash TEXT,
    domain TEXT,
    url TEXT,
    event_type TEXT NOT NULL,
    severity INTEGER NOT NULL,
    rule_hint TEXT,
    status TEXT NOT NULL,
    raw_log TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    tags_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_host ON events(host);
CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(source_ip);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL,
    severity_score INTEGER NOT NULL,
    confidence REAL NOT NULL,
    status TEXT NOT NULL,
    host TEXT NOT NULL,
    source_ip TEXT,
    username TEXT,
    source TEXT NOT NULL,
    mitre_tactic TEXT,
    mitre_technique TEXT,
    hit_count INTEGER NOT NULL DEFAULT 1,
    event_ids_json TEXT NOT NULL,
    matched_iocs_json TEXT NOT NULL,
    incident_id TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    detection_latency_ms REAL NOT NULL DEFAULT 0.0,
    details_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_rule_host_ip ON alerts(rule_id, host, source_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_incident ON alerts(incident_id);
CREATE INDEX IF NOT EXISTS idx_alerts_last_seen ON alerts(last_seen DESC);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    status TEXT NOT NULL,
    severity TEXT NOT NULL,
    risk_score REAL NOT NULL,
    confidence REAL NOT NULL,
    affected_hosts_json TEXT NOT NULL,
    source_ips_json TEXT NOT NULL,
    usernames_json TEXT NOT NULL,
    mitre_techniques_json TEXT NOT NULL,
    mitre_tactics_json TEXT NOT NULL,
    alert_ids_json TEXT NOT NULL,
    event_ids_json TEXT NOT NULL,
    matched_iocs_json TEXT NOT NULL,
    risk_breakdown_json TEXT,
    is_multi_stage INTEGER NOT NULL DEFAULT 0,
    timeline_json TEXT NOT NULL,
    notes_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_incidents_updated ON incidents(updated_at DESC);

CREATE TABLE IF NOT EXISTS assets (
    asset_id TEXT PRIMARY KEY,
    hostname TEXT NOT NULL UNIQUE,
    ip_address TEXT NOT NULL,
    mac_address TEXT,
    os_type TEXT NOT NULL,
    role TEXT NOT NULL,
    criticality REAL NOT NULL,
    open_ports_json TEXT NOT NULL,
    services_json TEXT NOT NULL,
    status TEXT NOT NULL,
    is_authorized INTEGER NOT NULL DEFAULT 1,
    metadata_json TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS iocs (
    ioc_id TEXT PRIMARY KEY,
    ioc_type TEXT NOT NULL,
    value TEXT NOT NULL,
    threat_type TEXT NOT NULL,
    source TEXT NOT NULL,
    confidence REAL NOT NULL,
    severity TEXT NOT NULL,
    ttl_days INTEGER NOT NULL,
    expires_at TEXT NOT NULL,
    tags_json TEXT NOT NULL,
    is_allowlisted INTEGER NOT NULL DEFAULT 0,
    description TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(ioc_type, value)
);

CREATE TABLE IF NOT EXISTS ai_investigations (
    investigation_id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    analysis_mode TEXT NOT NULL,
    provider_used TEXT NOT NULL,
    report_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS response_actions (
    action_id TEXT PRIMARY KEY,
    playbook_id TEXT NOT NULL,
    playbook_name TEXT NOT NULL,
    action_type TEXT NOT NULL,
    incident_id TEXT,
    target TEXT NOT NULL,
    requires_approval INTEGER NOT NULL,
    status TEXT NOT NULL,
    execution_mode TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    approved_by TEXT,
    justification TEXT NOT NULL,
    execution_output TEXT NOT NULL,
    rollback_command TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    audit_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    outcome TEXT NOT NULL,
    details_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_artifacts (
    evidence_id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL,
    artifact_name TEXT NOT NULL,
    artifact_type TEXT NOT NULL,
    storage_path TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    integrity_status TEXT NOT NULL,
    collected_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_verified_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS chain_of_custody (
    custody_id TEXT PRIMARY KEY,
    evidence_id TEXT NOT NULL,
    incident_id TEXT NOT NULL,
    action TEXT NOT NULL,
    actor TEXT NOT NULL,
    sha256_at_event TEXT NOT NULL,
    notes TEXT NOT NULL,
    timestamp TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS fim_baselines (
    file_path TEXT PRIMARY KEY,
    sha256_hash TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    mtime REAL NOT NULL,
    updated_at TEXT NOT NULL
);
"""


class DatabaseManager:
    """Thread-safe SQLite manager providing transactional helpers."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self.initialize()

    def initialize(self) -> None:
        with self._lock:
            self._conn.executescript(SCHEMA_SQL)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            try:
                yield self._conn
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        with self.transaction() as conn:
            conn.execute(sql, params)

    def fetch_one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        with self._lock:
            cur = self._conn.execute(sql, params)
            row = cur.fetchone()
            return dict(row) if row is not None else None

    def fetch_all(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        with self._lock:
            cur = self._conn.execute(sql, params)
            return [dict(r) for r in cur.fetchall()]

    @staticmethod
    def dumps(data: Any) -> str:
        return json.dumps(data, ensure_ascii=False, sort_keys=False)

    @staticmethod
    def loads(raw: str | None, default: Any) -> Any:
        if not raw:
            return default
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return default
