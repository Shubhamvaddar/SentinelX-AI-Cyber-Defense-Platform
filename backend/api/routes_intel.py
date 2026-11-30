"""Threat Intelligence IOC management and enrichment endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from backend.api.deps import AppState, get_state, verify_api_key
from backend.database.models import IOCCreate, IOCImportBatch, IOCRecord

router = APIRouter(prefix="/api/intel", tags=["Threat Intelligence"])


@router.get("/iocs", response_model=list[IOCRecord])
def list_iocs(
    include_expired: bool = True,
    ioc_type: str | None = None,
    state: AppState = Depends(get_state),
) -> list[IOCRecord]:
    return state.threat_intel.list_iocs(include_expired=include_expired, ioc_type=ioc_type)


@router.post("/iocs", response_model=IOCRecord)
def create_ioc(
    body: IOCCreate,
    _: str = Depends(verify_api_key),
    state: AppState = Depends(get_state),
) -> IOCRecord:
    return state.threat_intel.upsert_ioc(body)


@router.post("/iocs/import")
def import_iocs(
    body: IOCImportBatch,
    _: str = Depends(verify_api_key),
    state: AppState = Depends(get_state),
) -> dict[str, Any]:
    imported = [state.threat_intel.upsert_ioc(item) for item in body.indicators]
    return {"imported_count": len(imported), "indicators": imported}


@router.get("/lookup")
def lookup_ioc(
    value: str = Query(..., min_length=1),
    state: AppState = Depends(get_state),
) -> dict[str, Any]:
    matches = state.threat_intel.lookup(value)
    return {"query": value, "matched": len(matches) > 0, "results": matches}


@router.delete("/iocs/{ioc_id}")
def delete_ioc(
    ioc_id: str,
    _: str = Depends(verify_api_key),
    state: AppState = Depends(get_state),
) -> dict[str, Any]:
    deleted = state.threat_intel.delete_ioc(ioc_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"IOC {ioc_id} not found.")
    return {"deleted": True, "ioc_id": ioc_id}


@router.post("/purge-expired")
def purge_expired_iocs(
    _: str = Depends(verify_api_key),
    state: AppState = Depends(get_state),
) -> dict[str, int]:
    count = state.threat_intel.purge_expired()
    return {"purged_count": count}
