"""DFIR forensic evidence preservation, SHA-256 verification, chain of custody, and report export."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import PlainTextResponse

from backend.api.deps import AppState, get_state, verify_api_key
from backend.database.models import (
    ChainOfCustodyRecord,
    EvidenceArtifactRecord,
    EvidenceCaptureRequest,
    IntegrityVerificationResult,
)

router = APIRouter(prefix="/api/dfir", tags=["DFIR"])


@router.post("/capture", response_model=EvidenceArtifactRecord)
def capture_evidence(
    body: EvidenceCaptureRequest,
    _: str = Depends(verify_api_key),
    state: AppState = Depends(get_state),
) -> EvidenceArtifactRecord:
    try:
        return state.dfir_service.capture_incident_bundle(
            incident_id=body.incident_id,
            collected_by=body.collected_by,
            notes=body.notes,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/artifacts", response_model=list[EvidenceArtifactRecord])
def list_artifacts(
    incident_id: str | None = None,
    state: AppState = Depends(get_state),
) -> list[EvidenceArtifactRecord]:
    return state.dfir_service.list_artifacts(incident_id=incident_id)


@router.post("/verify/{evidence_id}", response_model=IntegrityVerificationResult)
def verify_artifact(
    evidence_id: str,
    actor: str = Depends(verify_api_key),
    state: AppState = Depends(get_state),
) -> IntegrityVerificationResult:
    try:
        return state.dfir_service.verify_integrity(evidence_id, actor=actor)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/custody", response_model=list[ChainOfCustodyRecord])
def list_custody(
    evidence_id: str | None = None,
    state: AppState = Depends(get_state),
) -> list[ChainOfCustodyRecord]:
    return state.dfir_service.list_custody(evidence_id=evidence_id)


@router.get("/report/{incident_id}")
def export_report(
    incident_id: str,
    actor: str = Depends(verify_api_key),
    state: AppState = Depends(get_state),
) -> PlainTextResponse:
    try:
        md = state.dfir_service.export_incident_markdown(incident_id, actor=actor)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return PlainTextResponse(content=md, media_type="text/markdown")
