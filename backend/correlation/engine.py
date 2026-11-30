"""SentinelX Correlation Engine: event ingestion, deduplication, multi-stage correlation, and risk scoring."""

from __future__ import annotations

import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from backend.config import Settings
from backend.correlation.normalizer import normalize_event
from backend.database.db import DatabaseManager
from backend.database.models import (
    AlertRecord,
    EventIngestResponse,
    IncidentRecord,
    SecurityEvent,
    utc_now_iso,
)
from backend.risk.scorer import calculate_incident_risk
from backend.services.assets import AssetService
from backend.services.threat_intel import ThreatIntelService
from detection.engine import DetectionEngine, DetectionRule, RuleMatch


def _parse_ts(ts_str: str) -> float:
    try:
        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return datetime.now(timezone.utc).timestamp()


class CorrelationEngine:
    """Orchestrates event normalization, TI matching, Sigma detection, deduplication, and incident correlation."""

    def __init__(
        self,
        db: DatabaseManager,
        settings: Settings,
        detection_engine: DetectionEngine,
        threat_intel: ThreatIntelService,
        asset_service: AssetService,
    ) -> None:
        self.db = db
        self.settings = settings
        self.detection_engine = detection_engine
        self.threat_intel = threat_intel
        self.asset_service = asset_service
        self._lock = threading.RLock()

    def process_batch(
        self, raw_events: list[dict[str, Any]], source_hint: str | None = None
    ) -> EventIngestResponse:
        """Ingest, normalize, detect, enrich, deduplicate, and correlate a batch of events."""
        started = time.perf_counter()
        normalized_events: list[SecurityEvent] = []
        triggered_alerts: dict[str, AlertRecord] = {}
        affected_incidents: set[str] = set()

        with self._lock:
            for raw in raw_events:
                ev_start = time.perf_counter()
                event = normalize_event(raw, source_hint=source_hint)
                self._store_event(event)
                normalized_events.append(event)

                # Update asset inventory / detect unknown asset
                asset = self.asset_service.touch_from_event(event)
                if not asset.is_authorized and event.event_type != "unknown_asset_detected":
                    # Annotate metadata that host is unauthorized without infinite recursion
                    event.tags = list(dict.fromkeys([*event.tags, "unauthorized_asset"]))

                # Enrich with Threat Intelligence
                matched_iocs = self.threat_intel.match_event(event)

                # Run Sigma / stateful detection engine
                rule_matches = self.detection_engine.evaluate(event)

                # If active malicious IOC matched and no explicit rule caught it, emit IOC alert
                if matched_iocs and not rule_matches:
                    top_ioc = max(matched_iocs, key=lambda x: float(x.get("confidence", 0.5)))
                    ioc_rule = DetectionRule(
                        rule_id="SX-RULE-IOC",
                        title=f"Threat Intelligence IOC Match ({top_ioc['ioc_type'].upper()})",
                        description=f"Observed traffic or artifact matching IOC {top_ioc['value']} ({top_ioc['threat_type']}).",
                        status="stable",
                        severity=str(top_ioc.get("severity", "high")),
                        severity_score=9 if top_ioc.get("severity") == "critical" else 7,
                        confidence=float(top_ioc.get("confidence", 0.9)),
                        mitre_tactic="Command and Control",
                        mitre_technique="T1071.001",
                        detection={},
                    )
                    rule_matches.append(
                        RuleMatch(
                            rule=ioc_rule,
                            matched_event_ids=[event.event_id],
                            details={"ioc_match": top_ioc},
                        )
                    )

                ev_latency_ms = round((time.perf_counter() - ev_start) * 1000.0, 3)

                for match in rule_matches:
                    alert = self._upsert_dedup_alert(
                        event=event,
                        match=match,
                        matched_iocs=matched_iocs,
                        latency_ms=ev_latency_ms,
                    )
                    inc_id = self._correlate_alert_to_incident(alert, event)
                    alert.incident_id = inc_id
                    triggered_alerts[alert.alert_id] = alert
                    affected_incidents.add(inc_id)

        total_ms = round((time.perf_counter() - started) * 1000.0, 3)
        return EventIngestResponse(
            ingested_count=len(normalized_events),
            events=normalized_events,
            alerts_triggered=list(triggered_alerts.values()),
            incidents_affected=sorted(affected_incidents),
            processing_ms=total_ms,
        )

    def _store_event(self, event: SecurityEvent) -> None:
        self.db.execute(
            """
            INSERT OR REPLACE INTO events (
                event_id, timestamp, source, host, source_ip, dest_ip, dest_port, protocol,
                username, process_name, parent_process, command_line, file_path, file_hash,
                domain, url, event_type, severity, rule_hint, status, raw_log,
                metadata_json, tags_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.event_id,
                event.timestamp,
                event.source,
                event.host,
                event.source_ip,
                event.dest_ip,
                event.dest_port,
                event.protocol,
                event.username,
                event.process_name,
                event.parent_process,
                event.command_line,
                event.file_path,
                event.file_hash,
                event.domain,
                event.url,
                event.event_type,
                event.severity,
                event.rule_hint,
                event.status,
                event.raw_log,
                DatabaseManager.dumps(event.metadata),
                DatabaseManager.dumps(event.tags),
                utc_now_iso(),
            ),
        )

    def _upsert_dedup_alert(
        self,
        event: SecurityEvent,
        match: RuleMatch,
        matched_iocs: list[dict[str, Any]],
        latency_ms: float,
    ) -> AlertRecord:
        rule = match.rule
        now_ts = _parse_ts(event.timestamp)
        dedup_cutoff = now_ts - self.settings.dedup_window_sec

        # Suppress if source_ip is explicitly allowlisted (unless rule is FIM/Auth-on-host)
        allowlisted_fp = bool(
            event.source_ip
            and self.threat_intel.is_allowlisted(event.source_ip)
            and rule.rule_id in {"SX-RULE-004", "SX-RULE-009"}
        )

        existing = self.db.fetch_one(
            """
            SELECT * FROM alerts
            WHERE rule_id = ? AND host = ? AND COALESCE(source_ip, '') = COALESCE(?, '')
              AND status != 'resolved'
            ORDER BY last_seen DESC LIMIT 1
            """,
            (rule.rule_id, event.host, event.source_ip),
        )

        if existing and _parse_ts(existing["last_seen"]) >= dedup_cutoff:
            old_eids = DatabaseManager.loads(existing["event_ids_json"], [])
            merged_eids = list(dict.fromkeys([*old_eids, *match.matched_event_ids]))
            old_iocs = DatabaseManager.loads(existing["matched_iocs_json"], [])
            merged_iocs = self._merge_iocs(old_iocs, matched_iocs)
            new_hits = int(existing["hit_count"]) + 1
            new_last_seen = max(existing["last_seen"], event.timestamp)

            self.db.execute(
                """
                UPDATE alerts SET
                    hit_count = ?, event_ids_json = ?, matched_iocs_json = ?,
                    last_seen = ?, details_json = ?
                WHERE alert_id = ?
                """,
                (
                    new_hits,
                    DatabaseManager.dumps(merged_eids),
                    DatabaseManager.dumps(merged_iocs),
                    new_last_seen,
                    DatabaseManager.dumps(match.details),
                    existing["alert_id"],
                ),
            )
            row = self.db.fetch_one("SELECT * FROM alerts WHERE alert_id = ?", (existing["alert_id"],))
            assert row is not None
            return self.row_to_alert(row)

        alert_id = f"sx-alt-{uuid.uuid4().hex[:10]}"
        status = "false_positive" if allowlisted_fp else "open"
        self.db.execute(
            """
            INSERT INTO alerts (
                alert_id, rule_id, rule_name, title, description, severity, severity_score,
                confidence, status, host, source_ip, username, source, mitre_tactic,
                mitre_technique, hit_count, event_ids_json, matched_iocs_json,
                incident_id, first_seen, last_seen, detection_latency_ms, details_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert_id,
                rule.rule_id,
                rule.title,
                f"{rule.title} on {event.host}",
                rule.description,
                rule.severity,
                rule.severity_score,
                rule.confidence,
                status,
                event.host,
                event.source_ip,
                event.username,
                event.source,
                rule.mitre_tactic,
                rule.mitre_technique,
                1,
                DatabaseManager.dumps(match.matched_event_ids),
                DatabaseManager.dumps(matched_iocs),
                None,
                event.timestamp,
                event.timestamp,
                latency_ms,
                DatabaseManager.dumps(match.details),
            ),
        )
        row = self.db.fetch_one("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,))
        assert row is not None
        return self.row_to_alert(row)

    @staticmethod
    def _merge_iocs(existing: list[dict[str, Any]], incoming: list[dict[str, Any]]) -> list[dict[str, Any]]:
        by_id: dict[str, dict[str, Any]] = {}
        for item in [*existing, *incoming]:
            key = str(item.get("ioc_id") or item.get("value"))
            by_id[key] = item
        return list(by_id.values())

    def _correlate_alert_to_incident(self, alert: AlertRecord, event: SecurityEvent) -> str:
        """Group alerts into incidents by source IP or host/user within correlation_window_sec."""
        if alert.incident_id:
            self.recompute_incident(alert.incident_id)
            return alert.incident_id

        now_ts = _parse_ts(alert.last_seen)
        corr_cutoff = now_ts - self.settings.correlation_window_sec

        open_incidents = self.db.fetch_all(
            "SELECT * FROM incidents WHERE status NOT IN ('resolved', 'closed') ORDER BY updated_at DESC"
        )
        matched_inc: dict[str, Any] | None = None
        for inc in open_incidents:
            if _parse_ts(inc["updated_at"]) < corr_cutoff:
                continue
            inc_ips = DatabaseManager.loads(inc["source_ips_json"], [])
            inc_hosts = DatabaseManager.loads(inc["affected_hosts_json"], [])
            inc_users = DatabaseManager.loads(inc["usernames_json"], [])

            if alert.source_ip and alert.source_ip in inc_ips:
                matched_inc = inc
                break
            if alert.host in inc_hosts and (not alert.source_ip or not inc_ips):
                matched_inc = inc
                break
            if alert.username and alert.username in inc_users and alert.host in inc_hosts:
                matched_inc = inc
                break

        if matched_inc is None:
            year = datetime.now(timezone.utc).year
            cnt_row = self.db.fetch_one("SELECT COUNT(*) AS cnt FROM incidents")
            seq_num = int(cnt_row["cnt"]) + 1 if cnt_row else 1
            inc_id = f"SX-INC-{year}-{seq_num:04d}"
            # Guarantee uniqueness even if incidents were deleted
            while self.db.fetch_one("SELECT incident_id FROM incidents WHERE incident_id = ?", (inc_id,)):
                seq_num += 1
                inc_id = f"SX-INC-{year}-{seq_num:04d}"

            now_iso = utc_now_iso()
            timeline = [
                {
                    "timestamp": alert.first_seen,
                    "stage": alert.mitre_tactic or "Detection",
                    "rule_id": alert.rule_id,
                    "alert_id": alert.alert_id,
                    "summary": alert.title,
                    "source_ip": alert.source_ip,
                    "host": alert.host,
                }
            ]
            self.db.execute(
                """
                INSERT INTO incidents (
                    incident_id, title, category, status, severity, risk_score, confidence,
                    affected_hosts_json, source_ips_json, usernames_json,
                    mitre_techniques_json, mitre_tactics_json, alert_ids_json,
                    event_ids_json, matched_iocs_json, risk_breakdown_json,
                    is_multi_stage, timeline_json, notes_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    inc_id,
                    alert.title,
                    alert.rule_name,
                    "new",
                    alert.severity,
                    50.0,
                    alert.confidence,
                    DatabaseManager.dumps([alert.host]),
                    DatabaseManager.dumps([alert.source_ip] if alert.source_ip else []),
                    DatabaseManager.dumps([alert.username] if alert.username else []),
                    DatabaseManager.dumps([alert.mitre_technique] if alert.mitre_technique else []),
                    DatabaseManager.dumps([alert.mitre_tactic] if alert.mitre_tactic else []),
                    DatabaseManager.dumps([alert.alert_id]),
                    DatabaseManager.dumps(alert.event_ids),
                    DatabaseManager.dumps(alert.matched_iocs),
                    None,
                    0,
                    DatabaseManager.dumps(timeline),
                    DatabaseManager.dumps([]),
                    now_iso,
                    now_iso,
                ),
            )
            self.db.execute(
                "UPDATE alerts SET incident_id = ? WHERE alert_id = ?", (inc_id, alert.alert_id)
            )
            self.recompute_incident(inc_id)
            return inc_id

        inc_id = matched_inc["incident_id"]
        self.db.execute(
            "UPDATE alerts SET incident_id = ? WHERE alert_id = ?", (inc_id, alert.alert_id)
        )
        self.recompute_incident(inc_id, new_timeline_alert=alert)
        return inc_id

    def recompute_incident(
        self, incident_id: str, new_timeline_alert: AlertRecord | None = None
    ) -> IncidentRecord | None:
        inc_row = self.db.fetch_one("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,))
        if not inc_row:
            return None

        alert_rows = self.db.fetch_all(
            "SELECT * FROM alerts WHERE incident_id = ? ORDER BY first_seen ASC", (incident_id,)
        )
        alerts = [self.row_to_alert(r) for r in alert_rows]
        hosts = sorted({a.host for a in alerts if a.host})
        ips = sorted({a.source_ip for a in alerts if a.source_ip})
        users = sorted({a.username for a in alerts if a.username})
        techniques = sorted({a.mitre_technique for a in alerts if a.mitre_technique})
        tactics = sorted({a.mitre_tactic for a in alerts if a.mitre_tactic})
        alert_ids = [a.alert_id for a in alerts]
        event_ids = list(dict.fromkeys(eid for a in alerts for eid in a.event_ids))
        matched_iocs = self._merge_iocs([], [ioc for a in alerts for ioc in a.matched_iocs])

        is_multi_stage = len(techniques) >= 2 or len({a.rule_id for a in alerts}) >= 2
        max_crit = self.asset_service.get_max_criticality(hosts)
        breakdown = calculate_incident_risk(
            alerts=alerts,
            max_asset_criticality=max_crit,
            is_multi_stage=is_multi_stage,
        )

        timeline = DatabaseManager.loads(inc_row["timeline_json"], [])
        existing_tl_alerts = {item.get("alert_id") for item in timeline}
        for a in alerts:
            if a.alert_id not in existing_tl_alerts:
                timeline.append(
                    {
                        "timestamp": a.first_seen,
                        "stage": a.mitre_tactic or "Detection",
                        "rule_id": a.rule_id,
                        "alert_id": a.alert_id,
                        "summary": a.title,
                        "source_ip": a.source_ip,
                        "host": a.host,
                    }
                )
        timeline.sort(key=lambda item: item.get("timestamp", ""))

        title = inc_row["title"]
        category = inc_row["category"]
        if is_multi_stage:
            target_str = ", ".join(hosts[:2])
            src_str = ips[0] if ips else "local"
            title = f"Multi-Stage Attack Chain targeting {target_str} (src: {src_str})"
            category = "Multi-Stage Intrusion"

        max_conf = max((a.confidence for a in alerts), default=0.5)
        now_iso = utc_now_iso()
        self.db.execute(
            """
            UPDATE incidents SET
                title = ?, category = ?, severity = ?, risk_score = ?, confidence = ?,
                affected_hosts_json = ?, source_ips_json = ?, usernames_json = ?,
                mitre_techniques_json = ?, mitre_tactics_json = ?, alert_ids_json = ?,
                event_ids_json = ?, matched_iocs_json = ?, risk_breakdown_json = ?,
                is_multi_stage = ?, timeline_json = ?, updated_at = ?
            WHERE incident_id = ?
            """,
            (
                title,
                category,
                breakdown.severity_label,
                breakdown.total_score,
                max_conf,
                DatabaseManager.dumps(hosts),
                DatabaseManager.dumps(ips),
                DatabaseManager.dumps(users),
                DatabaseManager.dumps(techniques),
                DatabaseManager.dumps(tactics),
                DatabaseManager.dumps(alert_ids),
                DatabaseManager.dumps(event_ids),
                DatabaseManager.dumps(matched_iocs),
                DatabaseManager.dumps(breakdown.model_dump()),
                1 if is_multi_stage else 0,
                DatabaseManager.dumps(timeline),
                now_iso,
                incident_id,
            ),
        )
        updated = self.db.fetch_one("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,))
        return self.row_to_incident(updated) if updated else None

    @staticmethod
    def row_to_alert(row: dict[str, Any]) -> AlertRecord:
        return AlertRecord(
            alert_id=row["alert_id"],
            rule_id=row["rule_id"],
            rule_name=row["rule_name"],
            title=row["title"],
            description=row["description"],
            severity=row["severity"],
            severity_score=int(row["severity_score"]),
            confidence=float(row["confidence"]),
            status=row["status"],
            host=row["host"],
            source_ip=row["source_ip"],
            username=row["username"],
            source=row["source"],
            mitre_tactic=row["mitre_tactic"],
            mitre_technique=row["mitre_technique"],
            hit_count=int(row["hit_count"]),
            event_ids=DatabaseManager.loads(row["event_ids_json"], []),
            matched_iocs=DatabaseManager.loads(row["matched_iocs_json"], []),
            incident_id=row["incident_id"],
            first_seen=row["first_seen"],
            last_seen=row["last_seen"],
            detection_latency_ms=float(row["detection_latency_ms"]),
            details=DatabaseManager.loads(row["details_json"], {}),
        )

    @staticmethod
    def row_to_incident(row: dict[str, Any]) -> IncidentRecord:
        rb_raw = DatabaseManager.loads(row["risk_breakdown_json"], None)
        return IncidentRecord(
            incident_id=row["incident_id"],
            title=row["title"],
            category=row["category"],
            status=row["status"],
            severity=row["severity"],
            risk_score=float(row["risk_score"]),
            confidence=float(row["confidence"]),
            affected_hosts=DatabaseManager.loads(row["affected_hosts_json"], []),
            source_ips=DatabaseManager.loads(row["source_ips_json"], []),
            usernames=DatabaseManager.loads(row["usernames_json"], []),
            mitre_techniques=DatabaseManager.loads(row["mitre_techniques_json"], []),
            mitre_tactics=DatabaseManager.loads(row["mitre_tactics_json"], []),
            alert_ids=DatabaseManager.loads(row["alert_ids_json"], []),
            event_ids=DatabaseManager.loads(row["event_ids_json"], []),
            matched_iocs=DatabaseManager.loads(row["matched_iocs_json"], []),
            risk_breakdown=rb_raw,
            is_multi_stage=bool(row["is_multi_stage"]),
            timeline=DatabaseManager.loads(row["timeline_json"], []),
            notes=DatabaseManager.loads(row["notes_json"], []),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )
