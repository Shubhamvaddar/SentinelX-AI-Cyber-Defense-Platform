"""Asset inventory and isolated lab discovery endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from backend.api.deps import AppState, get_state, verify_api_key
from backend.database.models import AssetRecord, AssetScanRequest, AssetUpsert

router = APIRouter(prefix="/api/assets", tags=["Assets"])


@router.get("", response_model=list[AssetRecord])
def list_assets(state: AppState = Depends(get_state)) -> list[AssetRecord]:
    return state.asset_service.list_assets()


@router.post("", response_model=AssetRecord)
def upsert_asset(
    body: AssetUpsert,
    _: str = Depends(verify_api_key),
    state: AppState = Depends(get_state),
) -> AssetRecord:
    rec, is_new = state.asset_service.upsert_asset(body)
    if is_new and not rec.is_authorized:
        state.correlation_engine.process_batch(
            [
                {
                    "source": "asset_discovery",
                    "host": rec.hostname,
                    "source_ip": rec.ip_address,
                    "event_type": "unknown_asset_detected",
                    "severity": 6,
                    "raw_log": f"Unauthorized device discovered: hostname={rec.hostname} ip={rec.ip_address} mac={rec.mac_address}",
                }
            ]
        )
    return rec


@router.post("/scan")
def scan_lab_assets(
    body: AssetScanRequest,
    _: str = Depends(verify_api_key),
    state: AppState = Depends(get_state),
) -> dict[str, Any]:
    try:
        return state.asset_service.discover_local_and_lab(
            subnet_cidr=body.subnet_cidr, use_nmap=body.use_nmap
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
