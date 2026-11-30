"""System overview, real host telemetry collection, simulation runner, and validation metrics endpoints."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from backend.api.deps import AppState, get_state, verify_api_key
from backend.database.db import DatabaseManager
from backend.database.models import AssetUpsert
from tests.simulations.campus_scenarios import CAMPUS_SCENARIO_REGISTRY, CAMPUS_SIM_ASSETS
from tests.simulations.scenarios import SCENARIO_REGISTRY
from tests.validation.benchmark_eval import run_benchmark

router = APIRouter(prefix="/api/system", tags=["System"])


class SimulateRequest(BaseModel):
    scenario: str = "all"


@router.get("/health")
def health(state: AppState = Depends(get_state)) -> dict[str, Any]:
    return {
        "status": "healthy",
        "service": "SentinelX Cyber Defense Platform",
        "env": state.settings.env,
        "rules_loaded": len(state.detection_engine.rules),
        "llm_provider": state.settings.llm_provider,
        "llm_configured": bool(state.settings.gemini_api_key or state.settings.openai_api_key),
    }


@router.get("/overview")
def get_overview(state: AppState = Depends(get_state)) -> dict[str, Any]:
    ev_cnt = int((state.db.fetch_one("SELECT COUNT(*) AS c FROM events") or {"c": 0})["c"])
    alt_cnt = int((state.db.fetch_one("SELECT COUNT(*) AS c FROM alerts WHERE status != 'false_positive'") or {"c": 0})["c"])
    inc_rows = state.db.fetch_all("SELECT status, severity, risk_score, affected_hosts_json FROM incidents")
    open_incs = [r for r in inc_rows if r["status"] not in ("resolved", "closed")]
    asset_rows = state.db.fetch_all("SELECT status FROM assets")
    ioc_cnt = int((state.db.fetch_one("SELECT COUNT(*) AS c FROM iocs WHERE is_allowlisted = 0") or {"c": 0})["c"])
    pending_soar = int(
        (state.db.fetch_one("SELECT COUNT(*) AS c FROM response_actions WHERE status = 'pending_approval'") or {"c": 0})["c"]
    )
    evi_cnt = int((state.db.fetch_one("SELECT COUNT(*) AS c FROM evidence_artifacts") or {"c": 0})["c"])

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for r in state.db.fetch_all("SELECT severity FROM alerts WHERE status != 'false_positive'"):
        s = r["severity"]
        if s in sev_counts:
            sev_counts[s] += 1

    mean_risk = (
        round(sum(float(r["risk_score"]) for r in open_incs) / len(open_incs), 1)
        if open_incs
        else 0.0
    )

    source_dist = state.db.fetch_all(
        "SELECT source, COUNT(*) AS count FROM events GROUP BY source ORDER BY count DESC"
    )
    top_rules = state.db.fetch_all(
        "SELECT rule_id, rule_name, severity, SUM(hit_count) AS hits FROM alerts GROUP BY rule_id, rule_name, severity ORDER BY hits DESC LIMIT 6"
    )

    # Risk per host
    host_risks: dict[str, float] = {}
    for r in open_incs:
        for h in DatabaseManager.loads(r["affected_hosts_json"], []):
            host_risks[h] = max(host_risks.get(h, 0.0), float(r["risk_score"]))

    return {
        "kpis": {
            "total_events": ev_cnt,
            "active_alerts": alt_cnt,
            "open_incidents": len(open_incs),
            "total_incidents": len(inc_rows),
            "monitored_assets": len(asset_rows),
            "isolated_assets": sum(1 for a in asset_rows if a["status"] == "isolated"),
            "active_iocs": ioc_cnt,
            "pending_approvals": pending_soar,
            "preserved_evidence": evi_cnt,
            "mean_risk_score": mean_risk,
            "rules_loaded": len(state.detection_engine.rules),
        },
        "alert_severity_distribution": sev_counts,
        "events_by_source": source_dist,
        "top_triggered_rules": top_rules,
        "host_risk_scores": [
            {"host": h, "risk_score": sc}
            for h, sc in sorted(host_risks.items(), key=lambda kv: kv[1], reverse=True)
        ],
    }


@router.get("/host-metrics")
def get_host_metrics(state: AppState = Depends(get_state)) -> dict[str, Any]:
    return state.linux_collector.collect_host_metrics()


@router.post("/collect-host")
def collect_host_telemetry(
    _: str = Depends(verify_api_key),
    state: AppState = Depends(get_state),
) -> dict[str, Any]:
    metrics = state.linux_collector.collect_host_metrics()
    fim_events = state.linux_collector.scan_fim_directory()
    ssh_events = state.linux_collector.collect_sshd_journal(max_lines=30)
    raw_batch = [*fim_events, *ssh_events]
    ingest_res = (
        state.correlation_engine.process_batch(raw_batch)
        if raw_batch
        else None
    )
    return {
        "host_metrics": metrics,
        "fim_events_collected": len(fim_events),
        "ssh_events_collected": len(ssh_events),
        "alerts_triggered": len(ingest_res.alerts_triggered) if ingest_res else 0,
        "incidents_affected": ingest_res.incidents_affected if ingest_res else [],
    }


@router.post("/simulate")
def run_simulation(
    body: SimulateRequest,
    _: str = Depends(verify_api_key),
    state: AppState = Depends(get_state),
) -> dict[str, Any]:
    if body.scenario != "all" and body.scenario not in SCENARIO_REGISTRY:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown scenario '{body.scenario}'. Available: {list(SCENARIO_REGISTRY.keys())}",
        )
    names = list(SCENARIO_REGISTRY.keys()) if body.scenario == "all" else [body.scenario]
    results = []
    for name in names:
        events = SCENARIO_REGISTRY[name]()
        res = state.correlation_engine.process_batch(events)
        results.append(
            {
                "scenario": name,
                "ingested_count": res.ingested_count,
                "alerts_triggered": [a.alert_id for a in res.alerts_triggered],
                "incidents_affected": res.incidents_affected,
                "processing_ms": res.processing_ms,
            }
        )
    return {"executed": results}


@router.post("/simulate-campus")
def run_campus_simulation(
    body: SimulateRequest,
    _: str = Depends(verify_api_key),
    state: AppState = Depends(get_state),
) -> dict[str, Any]:
    """Activate isolated .campus.lab assets and replay IIIT-Dharwad-modeled offline scenarios."""
    for item in CAMPUS_SIM_ASSETS:
        state.asset_service.upsert_asset(AssetUpsert.model_validate(item))

    if body.scenario != "all" and body.scenario not in CAMPUS_SCENARIO_REGISTRY:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown campus scenario '{body.scenario}'. Available: {list(CAMPUS_SCENARIO_REGISTRY.keys())}",
        )
    names = (
        list(CAMPUS_SCENARIO_REGISTRY.keys())
        if body.scenario == "all"
        else [body.scenario]
    )
    results = []
    for name in names:
        events = CAMPUS_SCENARIO_REGISTRY[name]()
        res = state.correlation_engine.process_batch(events)
        results.append(
            {
                "scenario": name,
                "ingested_count": res.ingested_count,
                "alerts_triggered": [a.alert_id for a in res.alerts_triggered],
                "incidents_affected": res.incidents_affected,
                "processing_ms": res.processing_ms,
            }
        )
    return {"profile": "iiitdwd-isolated-campus-lab", "executed": results}


@router.get("/validation-metrics")
def get_validation_metrics(
    refresh: bool = False,
    state: AppState = Depends(get_state),
) -> dict[str, Any]:
    report_path = state.settings.project_root / "docs" / "reports" / "validation-metrics.json"
    if not refresh and report_path.exists():
        try:
            return json.loads(report_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            pass
    return run_benchmark(save_report=True)


@router.post("/reset-demo")
def reset_demo_state(
    _: str = Depends(verify_api_key),
    state: AppState = Depends(get_state),
) -> dict[str, str]:
    for tbl in (
        "events",
        "alerts",
        "incidents",
        "ai_investigations",
        "response_actions",
        "audit_logs",
        "evidence_artifacts",
        "chain_of_custody",
    ):
        state.db.execute(f"DELETE FROM {tbl}")
    state.detection_engine.reset_state()
    state.db.execute("UPDATE assets SET status = 'online' WHERE is_authorized = 1")
    return {"status": "reset_complete"}
