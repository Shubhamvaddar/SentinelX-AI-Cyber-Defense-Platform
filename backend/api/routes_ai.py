"""AI Security Analyst investigation endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from backend.api.deps import AppState, get_state, verify_api_key
from backend.database.models import AIInvestigationReport, AIInvestigationRequest

router = APIRouter(prefix="/api/ai", tags=["AI Analyst"])


@router.post("/investigate/{incident_id}", response_model=AIInvestigationReport)
def investigate_incident(
    incident_id: str,
    body: AIInvestigationRequest | None = None,
    _: str = Depends(verify_api_key),
    state: AppState = Depends(get_state),
) -> AIInvestigationReport:
    row = state.db.fetch_one("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,))
    if not row:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found.")
    inc = state.correlation_engine.row_to_incident(row)
    req = body or AIInvestigationRequest()
    return state.ai_analyst.investigate(
        incident=inc,
        analyst_question=req.analyst_question,
        prefer_cloud_llm=req.prefer_cloud_llm,
    )


@router.get("/investigations", response_model=list[AIInvestigationReport])
def list_investigations(
    incident_id: str | None = None,
    state: AppState = Depends(get_state),
) -> list[AIInvestigationReport]:
    return state.ai_analyst.list_investigations(incident_id=incident_id)
