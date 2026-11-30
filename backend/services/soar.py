"""SOAR Playbook Engine with lab-scope safety guardrails, analyst approval workflow, audit logging, and rollback."""

from __future__ import annotations

import ipaddress
import re
import uuid
from typing import Any

import yaml

from backend.config import Settings
from backend.database.db import DatabaseManager
from backend.database.models import (
    ApprovalDecision,
    ResponseActionRecord,
    ResponseActionRequest,
    utc_now_iso,
)
from backend.services.assets import AssetService
from backend.services.dfir import DFIRService

PROTECTED_ACCOUNTS = {"root", "administrator", "admin", "system", "shubham", "wheel"}
PROTECTED_HOSTS = {"fedora-soc-host", "sentinel-soc", "localhost"}


class SOARService:
    """Executes approval-gated incident response playbooks safely within lab boundaries."""

    def __init__(
        self,
        db: DatabaseManager,
        settings: Settings,
        asset_service: AssetService,
        dfir_service: DFIRService,
    ) -> None:
        self.db = db
        self.settings = settings
        self.asset_service = asset_service
        self.dfir_service = dfir_service
        self.playbooks = self._load_playbooks()

    def _load_playbooks(self) -> dict[str, dict[str, Any]]:
        if not self.settings.playbooks_path.exists():
            return {}
        with self.settings.playbooks_path.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        return {pb["playbook_id"]: pb for pb in data.get("playbooks", []) if "playbook_id" in pb}

    def list_playbooks(self) -> list[dict[str, Any]]:
        return list(self.playbooks.values())

    def _record_audit(
        self, actor: str, action: str, resource_type: str, resource_id: str, outcome: str, details: dict[str, Any]
    ) -> None:
        self.db.execute(
            """
            INSERT INTO audit_logs (
                audit_id, timestamp, actor, action, resource_type, resource_id, outcome, details_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                f"sx-aud-{uuid.uuid4().hex[:10]}",
                utc_now_iso(),
                actor,
                action,
                resource_type,
                resource_id,
                outcome,
                DatabaseManager.dumps(details),
            ),
        )

    def _validate_target_safety(self, action_type: str, target: str) -> tuple[bool, str]:
        if action_type == "block_lab_ip":
            try:
                ipaddress.ip_address(target)
            except ValueError:
                return False, f"Invalid IP target '{target}'."
            if self.settings.is_ip_protected(target):
                return False, f"Policy block: '{target}' is a protected SOC/management IP."
            if not self.settings.is_ip_in_lab_scope(target):
                return (
                    False,
                    f"Policy block: '{target}' is outside isolated lab CIDRs {self.settings.allowed_lab_cidrs}.",
                )
        elif action_type == "isolate_lab_host":
            if target.strip().lower() in PROTECTED_HOSTS:
                return False, f"Policy block: cannot isolate protected SOC server '{target}'."
        elif action_type == "disable_test_account":
            if target.strip().lower() in PROTECTED_ACCOUNTS:
                return False, f"Policy block: cannot disable privileged/host account '{target}'."
            if not re.match(r"^[a-zA-Z0-9._-]+$", target):
                return False, f"Invalid username characters in '{target}'."
        return True, "Target validated within isolated lab boundaries."

    def request_action(self, req: ResponseActionRequest) -> ResponseActionRecord:
        pb = self.playbooks.get(req.playbook_id)
        if not pb:
            raise ValueError(f"Unknown playbook_id: {req.playbook_id}")

        action_id = f"sx-act-{uuid.uuid4().hex[:10]}"
        now_iso = utc_now_iso()
        action_type = str(pb["action_type"])
        requires_approval = bool(pb.get("requires_approval", True))

        safe_ok, safety_msg = self._validate_target_safety(action_type, req.target)
        if not safe_ok:
            rec = ResponseActionRecord(
                action_id=action_id,
                playbook_id=req.playbook_id,
                playbook_name=str(pb["name"]),
                action_type=action_type,
                incident_id=req.incident_id,
                target=req.target,
                requires_approval=requires_approval,
                status="blocked_by_policy",
                execution_mode=self.settings.soar_execution_mode,
                requested_by=req.requested_by,
                approved_by=None,
                justification=req.justification,
                execution_output=safety_msg,
                rollback_command="",
                created_at=now_iso,
                updated_at=now_iso,
            )
            self._save_action(rec)
            self._record_audit(
                req.requested_by,
                "SOAR_POLICY_BLOCK",
                "response_action",
                action_id,
                "blocked",
                {"playbook_id": req.playbook_id, "target": req.target, "reason": safety_msg},
            )
            return rec

        status = "pending_approval" if requires_approval else "approved"
        rec = ResponseActionRecord(
            action_id=action_id,
            playbook_id=req.playbook_id,
            playbook_name=str(pb["name"]),
            action_type=action_type,
            incident_id=req.incident_id,
            target=req.target,
            requires_approval=requires_approval,
            status=status,  # type: ignore[arg-type]
            execution_mode=self.settings.soar_execution_mode,
            requested_by=req.requested_by,
            approved_by=None if requires_approval else "auto-low-impact",
            justification=req.justification,
            execution_output="Awaiting analyst approval before execution." if requires_approval else "",
            rollback_command="",
            created_at=now_iso,
            updated_at=now_iso,
        )
        self._save_action(rec)
        self._record_audit(
            req.requested_by,
            "SOAR_ACTION_REQUESTED",
            "response_action",
            action_id,
            status,
            {"playbook_id": req.playbook_id, "target": req.target, "incident_id": req.incident_id},
        )

        if not requires_approval:
            return self._execute_action(rec, actor="auto-low-impact")
        return rec

    def decide_approval(self, action_id: str, decision: ApprovalDecision) -> ResponseActionRecord:
        rec = self.get_action(action_id)
        if not rec:
            raise ValueError(f"Unknown action_id: {action_id}")
        if rec.status != "pending_approval":
            raise ValueError(f"Action {action_id} is '{rec.status}', not 'pending_approval'.")

        now_iso = utc_now_iso()
        if not decision.approved:
            self.db.execute(
                """
                UPDATE response_actions SET
                    status = 'rejected', approved_by = ?, execution_output = ?, updated_at = ?
                WHERE action_id = ?
                """,
                (
                    decision.approver,
                    f"Rejected by {decision.approver}: {decision.comment or 'No comment'}",
                    now_iso,
                    action_id,
                ),
            )
            self._record_audit(
                decision.approver,
                "SOAR_ACTION_REJECTED",
                "response_action",
                action_id,
                "rejected",
                {"comment": decision.comment},
            )
            updated = self.get_action(action_id)
            assert updated is not None
            return updated

        self.db.execute(
            "UPDATE response_actions SET status = 'approved', approved_by = ?, updated_at = ? WHERE action_id = ?",
            (decision.approver, now_iso, action_id),
        )
        self._record_audit(
            decision.approver,
            "SOAR_ACTION_APPROVED",
            "response_action",
            action_id,
            "approved",
            {"comment": decision.comment},
        )
        approved_rec = self.get_action(action_id)
        assert approved_rec is not None
        return self._execute_action(approved_rec, actor=decision.approver)

    def _execute_action(self, rec: ResponseActionRecord, actor: str) -> ResponseActionRecord:
        output = ""
        rollback = ""
        mode = self.settings.soar_execution_mode

        if rec.action_type == "block_lab_ip":
            output = (
                f"[{mode.upper()}] Applied lab firewall drop rule for {rec.target} "
                f"(nft add element inet sentinelx_lab blocklist {{ {rec.target} }})."
            )
            rollback = f"nft delete element inet sentinelx_lab blocklist {{ {rec.target} }}"
        elif rec.action_type == "isolate_lab_host":
            self.asset_service.set_host_status(rec.target, "isolated")
            output = (
                f"[{mode.upper()}] Host '{rec.target}' transitioned to ISOLATED state; "
                "management-only Wazuh control channel retained."
            )
            rollback = f"Restore host '{rec.target}' status to online and flush quarantine policy."
        elif rec.action_type == "disable_test_account":
            output = f"[{mode.upper()}] Locked lab test account '{rec.target}' (usermod -L {rec.target})."
            rollback = f"usermod -U {rec.target}"
        elif rec.action_type == "preserve_forensic_bundle":
            inc_id = rec.incident_id or rec.target
            artifact = self.dfir_service.capture_incident_bundle(
                incident_id=inc_id, collected_by=actor, notes="Captured via SOAR playbook PB-COLLECT-DFIR"
            )
            output = (
                f"Preserved DFIR bundle {artifact.evidence_id} "
                f"(SHA-256: {artifact.sha256_hash[:16]}...) at {artifact.storage_path}."
            )
            rollback = "Immutable forensic evidence — rollback not applicable."

        now_iso = utc_now_iso()
        self.db.execute(
            """
            UPDATE response_actions SET
                status = 'executed', execution_output = ?, rollback_command = ?, updated_at = ?
            WHERE action_id = ?
            """,
            (output, rollback, now_iso, rec.action_id),
        )
        if rec.incident_id and rec.action_type in {"block_lab_ip", "isolate_lab_host", "disable_test_account"}:
            self.db.execute(
                "UPDATE incidents SET status = 'contained', updated_at = ? WHERE incident_id = ? AND status IN ('new', 'investigating')",
                (now_iso, rec.incident_id),
            )

        self._record_audit(
            actor,
            "SOAR_ACTION_EXECUTED",
            "response_action",
            rec.action_id,
            "executed",
            {"action_type": rec.action_type, "target": rec.target, "output": output},
        )
        updated = self.get_action(rec.action_id)
        assert updated is not None
        return updated

    def rollback_action(self, action_id: str, actor: str = "soc-analyst") -> ResponseActionRecord:
        rec = self.get_action(action_id)
        if not rec:
            raise ValueError(f"Unknown action_id: {action_id}")
        if rec.status != "executed":
            raise ValueError(f"Only executed actions can be rolled back (current: {rec.status}).")
        if rec.action_type == "preserve_forensic_bundle":
            raise ValueError("Forensic evidence preservation cannot be rolled back.")

        if rec.action_type == "isolate_lab_host":
            self.asset_service.set_host_status(rec.target, "online")

        now_iso = utc_now_iso()
        new_output = f"{rec.execution_output} | [ROLLED BACK by {actor} at {now_iso}: {rec.rollback_command}]"
        self.db.execute(
            "UPDATE response_actions SET status = 'rolled_back', execution_output = ?, updated_at = ? WHERE action_id = ?",
            (new_output, now_iso, action_id),
        )
        self._record_audit(
            actor,
            "SOAR_ACTION_ROLLED_BACK",
            "response_action",
            action_id,
            "rolled_back",
            {"target": rec.target, "rollback_command": rec.rollback_command},
        )
        updated = self.get_action(action_id)
        assert updated is not None
        return updated

    def _save_action(self, rec: ResponseActionRecord) -> None:
        self.db.execute(
            """
            INSERT INTO response_actions (
                action_id, playbook_id, playbook_name, action_type, incident_id, target,
                requires_approval, status, execution_mode, requested_by, approved_by,
                justification, execution_output, rollback_command, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                rec.action_id,
                rec.playbook_id,
                rec.playbook_name,
                rec.action_type,
                rec.incident_id,
                rec.target,
                1 if rec.requires_approval else 0,
                rec.status,
                rec.execution_mode,
                rec.requested_by,
                rec.approved_by,
                rec.justification,
                rec.execution_output,
                rec.rollback_command,
                rec.created_at,
                rec.updated_at,
            ),
        )

    @staticmethod
    def _row_to_action(row: dict[str, Any]) -> ResponseActionRecord:
        return ResponseActionRecord(
            action_id=row["action_id"],
            playbook_id=row["playbook_id"],
            playbook_name=row["playbook_name"],
            action_type=row["action_type"],
            incident_id=row["incident_id"],
            target=row["target"],
            requires_approval=bool(row["requires_approval"]),
            status=row["status"],
            execution_mode=row["execution_mode"],
            requested_by=row["requested_by"],
            approved_by=row["approved_by"],
            justification=row["justification"],
            execution_output=row["execution_output"],
            rollback_command=row["rollback_command"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def get_action(self, action_id: str) -> ResponseActionRecord | None:
        row = self.db.fetch_one("SELECT * FROM response_actions WHERE action_id = ?", (action_id,))
        return self._row_to_action(row) if row else None

    def list_actions(self, status: str | None = None) -> list[ResponseActionRecord]:
        if status:
            rows = self.db.fetch_all(
                "SELECT * FROM response_actions WHERE status = ? ORDER BY created_at DESC", (status,)
            )
        else:
            rows = self.db.fetch_all("SELECT * FROM response_actions ORDER BY created_at DESC")
        return [self._row_to_action(r) for r in rows]

    def list_audit_logs(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.db.fetch_all(
            "SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT ?", (limit,)
        )
        return [
            {
                "audit_id": r["audit_id"],
                "timestamp": r["timestamp"],
                "actor": r["actor"],
                "action": r["action"],
                "resource_type": r["resource_type"],
                "resource_id": r["resource_id"],
                "outcome": r["outcome"],
                "details": DatabaseManager.loads(r["details_json"], {}),
            }
            for r in rows
        ]
