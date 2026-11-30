"""Correlated incident lifecycle, investigation details, and analyst notes endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from backend.api.deps import AppState, get_state, verify_api_key
from backend.database.db import DatabaseManager
from backend.database.models import (
    IncidentNoteCreate,
    IncidentRecord,
    IncidentStatusUpdate,
    utc_now_iso,
)

router = APIRouter(prefix="/api/incidents", tags=["Incidents"])


@router.get("", response_model=list[IncidentRecord])
def list_incidents(
    status: str | None = None,
    severity: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    state: AppState = Depends(get_state),
) -> list[IncidentRecord]:
    clauses: list[str] = []
    params: list[Any] = []
    if status:
        clauses.append("status = ?")
        params.append(status.lower())
    if severity:
        clauses.append("severity = ?")
        params.append(severity.lower())
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit)
    rows = state.db.fetch_all(
        f"SELECT * FROM incidents {where_sql} ORDER BY risk_score DESC, updated_at DESC LIMIT ?",
        tuple(params),
    )
    return [state.correlation_engine.row_to_incident(r) for r in rows]


@router.get("/{incident_id}")
def get_incident_detail(
    incident_id: str,
    state: AppState = Depends(get_state),
) -> dict[str, Any]:
    row = state.db.fetch_one("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,))
    if not row:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found.")
    inc = state.correlation_engine.row_to_incident(row)

    alerts = [
        state.correlation_engine.row_to_alert(r)
        for r in state.db.fetch_all(
            "SELECT * FROM alerts WHERE incident_id = ? ORDER BY first_seen ASC", (incident_id,)
        )
    ]
    events: list[dict[str, Any]] = []
    if inc.event_ids:
        placeholders = ",".join("?" for _ in inc.event_ids)
        ev_rows = state.db.fetch_all(
            f"SELECT * FROM events WHERE event_id IN ({placeholders}) ORDER BY timestamp ASC",
            tuple(inc.event_ids),
        )
        for er in ev_rows:
            er["metadata"] = DatabaseManager.loads(er.pop("metadata_json", "{}"), {})
            er["tags"] = DatabaseManager.loads(er.pop("tags_json", "[]"), [])
            events.append(er)

    investigations = state.ai_analyst.list_investigations(incident_id=incident_id)
    actions = [a for a in state.soar_service.list_actions() if a.incident_id == incident_id]
    artifacts = state.dfir_service.list_artifacts(incident_id=incident_id)

    return {
        "incident": inc,
        "alerts": alerts,
        "events": events,
        "ai_investigations": investigations,
        "response_actions": actions,
        "evidence_artifacts": artifacts,
    }


@router.patch("/{incident_id}", response_model=IncidentRecord)
def update_incident_status(
    incident_id: str,
    body: IncidentStatusUpdate,
    actor: str = Depends(verify_api_key),
    state: AppState = Depends(get_state),
) -> IncidentRecord:
    row = state.db.fetch_one("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,))
    if not row:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found.")
    notes = DatabaseManager.loads(row["notes_json"], [])
    if body.note:
        notes.append({"timestamp": utc_now_iso(), "author": actor, "content": body.note})
    state.db.execute(
        "UPDATE incidents SET status = ?, notes_json = ?, updated_at = ? WHERE incident_id = ?",
        (body.status, DatabaseManager.dumps(notes), utc_now_iso(), incident_id),
    )
    updated = state.db.fetch_one("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,))
    assert updated is not None
    return state.correlation_engine.row_to_incident(updated)


@router.post("/{incident_id}/notes", response_model=IncidentRecord)
def add_incident_note(
    incident_id: str,
    body: IncidentNoteCreate,
    _: str = Depends(verify_api_key),
    state: AppState = Depends(get_state),
) -> IncidentRecord:
    row = state.db.fetch_one("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,))
    if not row:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found.")
    notes = DatabaseManager.loads(row["notes_json"], [])
    notes.append({"timestamp": utc_now_iso(), "author": body.author, "content": body.content})
    state.db.execute(
        "UPDATE incidents SET notes_json = ?, updated_at = ? WHERE incident_id = ?",
        (DatabaseManager.dumps(notes), utc_now_iso(), incident_id),
    )
    updated = state.db.fetch_one("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,))
    assert updated is not None
    return state.correlation_engine.row_to_incident(updated)
