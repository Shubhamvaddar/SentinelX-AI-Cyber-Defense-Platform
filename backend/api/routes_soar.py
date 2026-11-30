"""SOAR playbook execution, approval workflow, rollback, and audit trail endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from backend.api.deps import AppState, get_state, verify_api_key
from backend.database.models import (
    ApprovalDecision,
    ResponseActionRecord,
    ResponseActionRequest,
)

router = APIRouter(prefix="/api/soar", tags=["SOAR"])


@router.get("/playbooks")
def list_playbooks(state: AppState = Depends(get_state)) -> list[dict[str, Any]]:
    return state.soar_service.list_playbooks()


@router.get("/actions", response_model=list[ResponseActionRecord])
def list_actions(
    status: str | None = None,
    state: AppState = Depends(get_state),
) -> list[ResponseActionRecord]:
    return state.soar_service.list_actions(status=status)


@router.post("/actions", response_model=ResponseActionRecord)
def request_action(
    body: ResponseActionRequest,
    _: str = Depends(verify_api_key),
    state: AppState = Depends(get_state),
) -> ResponseActionRecord:
    try:
        return state.soar_service.request_action(body)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/actions/{action_id}/decide", response_model=ResponseActionRecord)
def decide_action(
    action_id: str,
    body: ApprovalDecision,
    _: str = Depends(verify_api_key),
    state: AppState = Depends(get_state),
) -> ResponseActionRecord:
    try:
        return state.soar_service.decide_approval(action_id, body)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/actions/{action_id}/rollback", response_model=ResponseActionRecord)
def rollback_action(
    action_id: str,
    actor: str = Depends(verify_api_key),
    state: AppState = Depends(get_state),
) -> ResponseActionRecord:
    try:
        return state.soar_service.rollback_action(action_id, actor=actor)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/audit-logs")
def list_audit_logs(
    limit: int = 100,
    state: AppState = Depends(get_state),
) -> list[dict[str, Any]]:
    return state.soar_service.list_audit_logs(limit=limit)
