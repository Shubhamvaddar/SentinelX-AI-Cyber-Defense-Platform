"""Alert feed and triage status update endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from backend.api.deps import AppState, get_state, verify_api_key
from backend.database.models import AlertRecord, AlertStatusUpdate

router = APIRouter(prefix="/api/alerts", tags=["Alerts"])


@router.get("", response_model=list[AlertRecord])
def list_alerts(
    severity: str | None = None,
    status: str | None = None,
    host: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    state: AppState = Depends(get_state),
) -> list[AlertRecord]:
    clauses: list[str] = []
    params: list[Any] = []
    if severity:
        clauses.append("severity = ?")
        params.append(severity.lower())
    if status:
        clauses.append("status = ?")
        params.append(status.lower())
    if host:
        clauses.append("host = ?")
        params.append(host)
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit)
    rows = state.db.fetch_all(
        f"SELECT * FROM alerts {where_sql} ORDER BY last_seen DESC LIMIT ?",
        tuple(params),
    )
    return [state.correlation_engine.row_to_alert(r) for r in rows]


@router.patch("/{alert_id}", response_model=AlertRecord)
def update_alert_status(
    alert_id: str,
    body: AlertStatusUpdate,
    _: str = Depends(verify_api_key),
    state: AppState = Depends(get_state),
) -> AlertRecord:
    row = state.db.fetch_one("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,))
    if not row:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found.")
    state.db.execute("UPDATE alerts SET status = ? WHERE alert_id = ?", (body.status, alert_id))
    if row["incident_id"]:
        state.correlation_engine.recompute_incident(row["incident_id"])
    updated = state.db.fetch_one("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,))
    assert updated is not None
    return state.correlation_engine.row_to_alert(updated)
