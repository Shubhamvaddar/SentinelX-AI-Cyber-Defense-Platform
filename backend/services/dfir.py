"""DFIR Evidence Preservation, SHA-256 Integrity Verification, and Chain-of-Custody Ledger."""

from __future__ import annotations

import hashlib
import json
import uuid
from pathlib import Path
from typing import Any

from backend.config import Settings
from backend.database.db import DatabaseManager
from backend.database.models import (
    ChainOfCustodyRecord,
    EvidenceArtifactRecord,
    IntegrityVerificationResult,
    utc_now_iso,
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class DFIRService:
    """Preserves forensic incident bundles with cryptographic SHA-256 verification and chain of custody."""

    def __init__(self, db: DatabaseManager, settings: Settings) -> None:
        self.db = db
        self.settings = settings
        self.settings.evidence_dir.mkdir(parents=True, exist_ok=True)

    def capture_incident_bundle(
        self,
        incident_id: str,
        collected_by: str = "dfir-engine",
        notes: str = "Automated forensic snapshot",
    ) -> EvidenceArtifactRecord:
        inc_row = self.db.fetch_one("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,))
        if not inc_row:
            raise ValueError(f"Incident {incident_id} not found.")

        alert_rows = self.db.fetch_all(
            "SELECT * FROM alerts WHERE incident_id = ? ORDER BY first_seen ASC", (incident_id,)
        )
        event_ids = DatabaseManager.loads(inc_row["event_ids_json"], [])
        events: list[dict[str, Any]] = []
        if event_ids:
            placeholders = ",".join("?" for _ in event_ids)
            events = self.db.fetch_all(
                f"SELECT * FROM events WHERE event_id IN ({placeholders}) ORDER BY timestamp ASC",
                tuple(event_ids),
            )
        ai_rows = self.db.fetch_all(
            "SELECT * FROM ai_investigations WHERE incident_id = ? ORDER BY created_at DESC",
            (incident_id,),
        )
        soar_rows = self.db.fetch_all(
            "SELECT * FROM response_actions WHERE incident_id = ? ORDER BY created_at ASC",
            (incident_id,),
        )

        bundle = {
            "schema_version": "sentinelx-dfir-1.0",
            "captured_at": utc_now_iso(),
            "collected_by": collected_by,
            "notes": notes,
            "incident": inc_row,
            "alerts": alert_rows,
            "events": events,
            "ai_investigations": ai_rows,
            "response_actions": soar_rows,
        }

        evidence_id = f"sx-evi-{uuid.uuid4().hex[:10]}"
        inc_dir = self.settings.evidence_dir / incident_id
        inc_dir.mkdir(parents=True, exist_ok=True)
        artifact_name = f"{incident_id}_{evidence_id}.json"
        artifact_path = inc_dir / artifact_name
        artifact_path.write_text(json.dumps(bundle, indent=2, ensure_ascii=False), encoding="utf-8")

        digest = sha256_file(artifact_path)
        size_bytes = artifact_path.stat().st_size
        now_iso = utc_now_iso()

        self.db.execute(
            """
            INSERT INTO evidence_artifacts (
                evidence_id, incident_id, artifact_name, artifact_type, storage_path,
                sha256_hash, size_bytes, integrity_status, collected_by, created_at, last_verified_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                evidence_id,
                incident_id,
                artifact_name,
                "incident_forensic_bundle",
                str(artifact_path),
                digest,
                size_bytes,
                "INTACT",
                collected_by,
                now_iso,
                now_iso,
            ),
        )
        self._append_custody(
            evidence_id=evidence_id,
            incident_id=incident_id,
            action="COLLECTED",
            actor=collected_by,
            sha256_at_event=digest,
            notes=notes,
        )
        rec = self.get_artifact(evidence_id)
        assert rec is not None
        return rec

    def _append_custody(
        self,
        evidence_id: str,
        incident_id: str,
        action: str,
        actor: str,
        sha256_at_event: str,
        notes: str,
    ) -> None:
        self.db.execute(
            """
            INSERT INTO chain_of_custody (
                custody_id, evidence_id, incident_id, action, actor, sha256_at_event, notes, timestamp
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                f"sx-coc-{uuid.uuid4().hex[:10]}",
                evidence_id,
                incident_id,
                action,
                actor,
                sha256_at_event,
                notes,
                utc_now_iso(),
            ),
        )

    def verify_integrity(self, evidence_id: str, actor: str = "soc-analyst") -> IntegrityVerificationResult:
        art = self.get_artifact(evidence_id)
        if not art:
            raise ValueError(f"Evidence artifact {evidence_id} not found.")

        path = Path(art.storage_path)
        now_iso = utc_now_iso()
        if not path.exists():
            self.db.execute(
                "UPDATE evidence_artifacts SET integrity_status = 'MISSING', last_verified_at = ? WHERE evidence_id = ?",
                (now_iso, evidence_id),
            )
            self._append_custody(
                evidence_id, art.incident_id, "VERIFY_MISSING", actor, "", "Evidence file missing from storage."
            )
            return IntegrityVerificationResult(
                evidence_id=evidence_id,
                expected_sha256=art.sha256_hash,
                computed_sha256=None,
                status="MISSING",
                verified_at=now_iso,
                details="Evidence artifact file does not exist on disk.",
            )

        computed = sha256_file(path)
        if computed == art.sha256_hash:
            status = "INTACT"
            details = "SHA-256 digest matches original acquisition hash."
            coc_action = "VERIFIED_INTACT"
        else:
            status = "TAMPERED"
            details = f"Hash mismatch! Expected {art.sha256_hash[:16]}..., got {computed[:16]}..."
            coc_action = "TAMPER_DETECTED"

        self.db.execute(
            "UPDATE evidence_artifacts SET integrity_status = ?, last_verified_at = ? WHERE evidence_id = ?",
            (status, now_iso, evidence_id),
        )
        self._append_custody(evidence_id, art.incident_id, coc_action, actor, computed, details)
        return IntegrityVerificationResult(
            evidence_id=evidence_id,
            expected_sha256=art.sha256_hash,
            computed_sha256=computed,
            status=status,  # type: ignore[arg-type]
            verified_at=now_iso,
            details=details,
        )

    def export_incident_markdown(self, incident_id: str, actor: str = "soc-analyst") -> str:
        """Generate a clean Markdown forensic & incident report."""
        inc = self.db.fetch_one("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,))
        if not inc:
            raise ValueError(f"Incident {incident_id} not found.")
        alerts = self.db.fetch_all(
            "SELECT * FROM alerts WHERE incident_id = ? ORDER BY first_seen ASC", (incident_id,)
        )
        ai_rows = self.db.fetch_all(
            "SELECT * FROM ai_investigations WHERE incident_id = ? ORDER BY created_at DESC LIMIT 1",
            (incident_id,),
        )
        artifacts = self.list_artifacts(incident_id=incident_id)
        for art in artifacts:
            self._append_custody(
                art.evidence_id,
                incident_id,
                "EXPORTED_REPORT",
                actor,
                art.sha256_hash,
                "Incident Markdown report generated.",
            )

        hosts = ", ".join(DatabaseManager.loads(inc["affected_hosts_json"], []))
        ips = ", ".join(DatabaseManager.loads(inc["source_ips_json"], [])) or "N/A"
        techniques = ", ".join(DatabaseManager.loads(inc["mitre_techniques_json"], [])) or "N/A"
        timeline = DatabaseManager.loads(inc["timeline_json"], [])

        lines = [
            f"# SentinelX Incident & DFIR Report — {inc['incident_id']}",
            "",
            f"- **Title:** {inc['title']}",
            f"- **Severity:** {inc['severity'].upper()} (Risk Score: {inc['risk_score']}/100)",
            f"- **Status:** {inc['status']}",
            f"- **Affected Hosts:** {hosts}",
            f"- **Source IPs:** {ips}",
            f"- **MITRE ATT&CK Techniques:** {techniques}",
            f"- **Created:** {inc['created_at']} | **Updated:** {inc['updated_at']}",
            "",
            "## Attack Timeline",
        ]
        for tl in timeline:
            lines.append(
                f"- `{tl.get('timestamp')}` — **[{tl.get('stage')}]** {tl.get('summary')} (Rule: `{tl.get('rule_id')}`)"
            )

        lines.extend(["", "## Correlated Alerts"])
        for a in alerts:
            lines.append(
                f"- `{a['alert_id']}` | **{a['rule_id']}** ({a['severity'].upper()}, hits={a['hit_count']}): {a['title']}"
            )

        if ai_rows:
            ai = DatabaseManager.loads(ai_rows[0]["report_json"], {})
            lines.extend(
                [
                    "",
                    f"## AI Analyst Assessment (`{ai.get('analysis_mode')}` / `{ai.get('provider_used')}`)",
                    ai.get("summary", ""),
                    "",
                    "### Confirmed Facts",
                ]
            )
            for fact in ai.get("confirmed_facts", []):
                eids = ", ".join(fact.get("evidence_ids", []))
                lines.append(f"- {fact.get('statement')} *(Evidence: `{eids}`)*")
            if ai.get("uncertainty_notes"):
                lines.extend(["", "### Uncertainty & Gaps"])
                for u in ai["uncertainty_notes"]:
                    lines.append(f"- {u}")

        if artifacts:
            lines.extend(["", "## Preserved Forensic Evidence (SHA-256)"])
            for art in artifacts:
                lines.append(
                    f"- `{art.evidence_id}` | `{art.artifact_name}` | Status: **{art.integrity_status}** | SHA-256: `{art.sha256_hash}`"
                )

        return "\n".join(lines)

    def list_artifacts(self, incident_id: str | None = None) -> list[EvidenceArtifactRecord]:
        if incident_id:
            rows = self.db.fetch_all(
                "SELECT * FROM evidence_artifacts WHERE incident_id = ? ORDER BY created_at DESC",
                (incident_id,),
            )
        else:
            rows = self.db.fetch_all("SELECT * FROM evidence_artifacts ORDER BY created_at DESC")
        return [EvidenceArtifactRecord.model_validate(r) for r in rows]

    def get_artifact(self, evidence_id: str) -> EvidenceArtifactRecord | None:
        row = self.db.fetch_one(
            "SELECT * FROM evidence_artifacts WHERE evidence_id = ?", (evidence_id,)
        )
        return EvidenceArtifactRecord.model_validate(row) if row else None

    def list_custody(self, evidence_id: str | None = None) -> list[ChainOfCustodyRecord]:
        if evidence_id:
            rows = self.db.fetch_all(
                "SELECT * FROM chain_of_custody WHERE evidence_id = ? ORDER BY timestamp ASC",
                (evidence_id,),
            )
        else:
            rows = self.db.fetch_all("SELECT * FROM chain_of_custody ORDER BY timestamp DESC LIMIT 100")
        return [ChainOfCustodyRecord.model_validate(r) for r in rows]
