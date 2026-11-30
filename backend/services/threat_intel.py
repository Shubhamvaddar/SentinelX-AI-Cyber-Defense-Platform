"""Threat Intelligence IOC management, expiration filtering, allowlist FP suppression, and event enrichment."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from backend.database.db import DatabaseManager
from backend.database.models import IOCCreate, IOCRecord, SecurityEvent, utc_now_iso


def _parse_iso(val: str) -> datetime:
    dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


class ThreatIntelService:
    """Manages Indicators of Compromise (IPs, domains, hashes, URLs) and enriches events."""

    def __init__(self, db: DatabaseManager, feeds_dir: str | Path) -> None:
        self.db = db
        self.feeds_dir = Path(feeds_dir)
        self.seed_default_feeds()

    def seed_default_feeds(self) -> None:
        """Load bundled safe lab test IOC feeds if the IOC store is currently empty."""
        row = self.db.fetch_one("SELECT COUNT(*) AS cnt FROM iocs")
        if row and int(row["cnt"]) > 0:
            return
        for fname in ("lab_test_iocs.json", "campus_sim_iocs.json", "allowlist.json"):
            fpath = self.feeds_dir / fname
            if not fpath.exists():
                continue
            with fpath.open("r", encoding="utf-8") as fh:
                payload = json.load(fh)
            for item in payload.get("indicators", []):
                self.upsert_ioc(IOCCreate.model_validate(item))

    @staticmethod
    def _row_to_ioc(row: dict[str, Any]) -> IOCRecord:
        now = datetime.now(timezone.utc)
        is_expired = _parse_iso(row["expires_at"]) <= now
        return IOCRecord(
            ioc_id=row["ioc_id"],
            ioc_type=row["ioc_type"],
            value=row["value"],
            threat_type=row["threat_type"],
            source=row["source"],
            confidence=float(row["confidence"]),
            severity=row["severity"],
            ttl_days=int(row["ttl_days"]),
            expires_at=row["expires_at"],
            tags=DatabaseManager.loads(row["tags_json"], []),
            is_allowlisted=bool(row["is_allowlisted"]),
            description=row["description"],
            created_at=row["created_at"],
            is_expired=is_expired,
        )

    def upsert_ioc(self, data: IOCCreate) -> IOCRecord:
        now = datetime.now(timezone.utc)
        now_iso = utc_now_iso()
        val_norm = data.value.strip().lower() if data.ioc_type in {"domain", "hash"} else data.value.strip()
        expires_at = (
            data.expires_at
            if data.expires_at
            else (now + timedelta(days=data.ttl_days)).isoformat().replace("+00:00", "Z")
        )
        existing = self.db.fetch_one(
            "SELECT ioc_id, created_at FROM iocs WHERE ioc_type = ? AND value = ?",
            (data.ioc_type, val_norm),
        )
        ioc_id = existing["ioc_id"] if existing else f"sx-ioc-{uuid.uuid4().hex[:10]}"
        created_at = existing["created_at"] if existing else now_iso

        self.db.execute(
            """
            INSERT INTO iocs (
                ioc_id, ioc_type, value, threat_type, source, confidence, severity,
                ttl_days, expires_at, tags_json, is_allowlisted, description, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(ioc_type, value) DO UPDATE SET
                threat_type=excluded.threat_type,
                source=excluded.source,
                confidence=excluded.confidence,
                severity=excluded.severity,
                ttl_days=excluded.ttl_days,
                expires_at=excluded.expires_at,
                tags_json=excluded.tags_json,
                is_allowlisted=excluded.is_allowlisted,
                description=excluded.description
            """,
            (
                ioc_id,
                data.ioc_type,
                val_norm,
                data.threat_type,
                data.source,
                float(data.confidence),
                data.severity,
                int(data.ttl_days),
                expires_at,
                DatabaseManager.dumps(data.tags),
                1 if data.is_allowlisted else 0,
                data.description,
                created_at,
            ),
        )
        row = self.db.fetch_one("SELECT * FROM iocs WHERE ioc_id = ?", (ioc_id,))
        assert row is not None
        return self._row_to_ioc(row)

    def list_iocs(self, include_expired: bool = True, ioc_type: str | None = None) -> list[IOCRecord]:
        if ioc_type:
            rows = self.db.fetch_all(
                "SELECT * FROM iocs WHERE ioc_type = ? ORDER BY created_at DESC", (ioc_type,)
            )
        else:
            rows = self.db.fetch_all("SELECT * FROM iocs ORDER BY created_at DESC")
        records = [self._row_to_ioc(r) for r in rows]
        if not include_expired:
            return [r for r in records if not r.is_expired]
        return records

    def lookup(self, value: str, ioc_type: str | None = None) -> list[IOCRecord]:
        val = value.strip()
        val_lower = val.lower()
        if ioc_type:
            rows = self.db.fetch_all(
                "SELECT * FROM iocs WHERE ioc_type = ? AND (value = ? OR LOWER(value) = ?)",
                (ioc_type, val, val_lower),
            )
        else:
            rows = self.db.fetch_all(
                "SELECT * FROM iocs WHERE value = ? OR LOWER(value) = ?",
                (val, val_lower),
            )
        return [self._row_to_ioc(r) for r in rows]

    def delete_ioc(self, ioc_id: str) -> bool:
        existing = self.db.fetch_one("SELECT ioc_id FROM iocs WHERE ioc_id = ?", (ioc_id,))
        if not existing:
            return False
        self.db.execute("DELETE FROM iocs WHERE ioc_id = ?", (ioc_id,))
        return True

    def purge_expired(self) -> int:
        now_iso = utc_now_iso()
        rows = self.db.fetch_all("SELECT ioc_id, expires_at FROM iocs")
        expired_ids = [r["ioc_id"] for r in rows if _parse_iso(r["expires_at"]) <= _parse_iso(now_iso)]
        for eid in expired_ids:
            self.db.execute("DELETE FROM iocs WHERE ioc_id = ?", (eid,))
        return len(expired_ids)

    def is_allowlisted(self, value: str | None) -> bool:
        if not value:
            return False
        matches = self.lookup(value)
        return any(m.is_allowlisted and not m.is_expired for m in matches)

    def match_event(self, event: SecurityEvent) -> list[dict[str, Any]]:
        """Check event observables against active, non-expired, non-allowlisted IOCs."""
        candidates: list[tuple[str, str]] = []
        if event.source_ip:
            candidates.append(("ip", event.source_ip))
        if event.dest_ip:
            candidates.append(("ip", event.dest_ip))
        if event.domain:
            candidates.append(("domain", event.domain.lower()))
        if event.file_hash:
            # Handle Sysmon 'SHA256=...' format gracefully
            cleaned_hash = event.file_hash.split("=")[-1].strip().lower()
            candidates.append(("hash", cleaned_hash))
        if event.url:
            candidates.append(("url", event.url))

        matched: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        for ioc_type, val in candidates:
            for rec in self.lookup(val, ioc_type=ioc_type):
                if rec.is_expired or rec.is_allowlisted or rec.ioc_id in seen_ids:
                    continue
                seen_ids.add(rec.ioc_id)
                matched.append(
                    {
                        "ioc_id": rec.ioc_id,
                        "ioc_type": rec.ioc_type,
                        "value": rec.value,
                        "threat_type": rec.threat_type,
                        "confidence": rec.confidence,
                        "severity": rec.severity,
                        "source": rec.source,
                    }
                )
            # Also allow suffix domain matching (e.g. abc123.exfil-node.tunnel.test -> exfil-node.tunnel.test)
            if ioc_type == "domain" and "." in val:
                active_domains = self.list_iocs(include_expired=False, ioc_type="domain")
                for rec in active_domains:
                    if rec.is_allowlisted or rec.ioc_id in seen_ids:
                        continue
                    if val == rec.value or val.endswith(f".{rec.value}"):
                        seen_ids.add(rec.ioc_id)
                        matched.append(
                            {
                                "ioc_id": rec.ioc_id,
                                "ioc_type": rec.ioc_type,
                                "value": rec.value,
                                "threat_type": rec.threat_type,
                                "confidence": rec.confidence,
                                "severity": rec.severity,
                                "source": rec.source,
                            }
                        )
        return matched
