"""Event ingestion and search endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from backend.api.deps import AppState, get_state, verify_api_key
from backend.database.db import DatabaseManager
from backend.database.models import EventIngestResponse, RawEventBatchIn

router = APIRouter(prefix="/api/events", tags=["Events"])


@router.post("/ingest", response_model=EventIngestResponse)
def ingest_events(
    payload: RawEventBatchIn,
    _: str = Depends(verify_api_key),
    state: AppState = Depends(get_state),
) -> EventIngestResponse:
    """Ingest and normalize Wazuh, Suricata, Zeek, Sysmon, Cloud, or canonical events."""
    return state.correlation_engine.process_batch(
        payload.events, source_hint=payload.source_hint
    )


@router.get("")
def list_events(
    host: str | None = None,
    source: str | None = None,
    event_type: str | None = None,
    search: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    state: AppState = Depends(get_state),
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if host:
        clauses.append("host = ?")
        params.append(host)
    if source:
        clauses.append("source = ?")
        params.append(source)
    if event_type:
        clauses.append("event_type = ?")
        params.append(event_type)
    if search:
        clauses.append("(raw_log LIKE ? OR source_ip LIKE ? OR command_line LIKE ? OR domain LIKE ?)")
        like = f"%{search}%"
        params.extend([like, like, like, like])

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit)
    rows = state.db.fetch_all(
        f"SELECT * FROM events {where_sql} ORDER BY timestamp DESC LIMIT ?",
        tuple(params),
    )
    for r in rows:
        r["metadata"] = DatabaseManager.loads(r.pop("metadata_json", "{}"), {})
        r["tags"] = DatabaseManager.loads(r.pop("tags_json", "[]"), [])
    return rows


@router.get("/{event_id}")
def get_event(event_id: str, state: AppState = Depends(get_state)) -> dict[str, Any]:
    row = state.db.fetch_one("SELECT * FROM events WHERE event_id = ?", (event_id,))
    if not row:
        raise HTTPException(status_code=404, detail=f"Event {event_id} not found.")
    row["metadata"] = DatabaseManager.loads(row.pop("metadata_json", "{}"), {})
    row["tags"] = DatabaseManager.loads(row.pop("tags_json", "[]"), [])
    return row
