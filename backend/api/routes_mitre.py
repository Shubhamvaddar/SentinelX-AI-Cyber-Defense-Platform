"""MITRE ATT&CK coverage matrix and detection rules inventory endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends

from backend.api.deps import AppState, get_state
from detection.mitre_catalog import MITRE_TACTICS_ORDER, MITRE_TECHNIQUES

router = APIRouter(prefix="/api", tags=["Detection & MITRE"])


@router.get("/rules")
def list_rules(state: AppState = Depends(get_state)) -> list[dict[str, Any]]:
    return state.detection_engine.get_rule_summaries()


@router.get("/mitre/coverage")
def get_mitre_coverage(state: AppState = Depends(get_state)) -> dict[str, Any]:
    rules = state.detection_engine.get_rule_summaries()
    alert_rows = state.db.fetch_all(
        "SELECT mitre_technique, COUNT(*) AS alert_count, COALESCE(SUM(hit_count), 0) AS hits FROM alerts GROUP BY mitre_technique"
    )
    hits_by_tech = {
        r["mitre_technique"]: {"alert_count": int(r["alert_count"]), "hits": int(r["hits"])}
        for r in alert_rows
        if r["mitre_technique"]
    }

    rules_by_tech: dict[str, list[dict[str, Any]]] = {}
    for rule in rules:
        tech = rule.get("mitre_technique")
        if tech:
            rules_by_tech.setdefault(tech, []).append(
                {
                    "rule_id": rule["rule_id"],
                    "title": rule["title"],
                    "severity": rule["severity"],
                }
            )

    tactics: list[dict[str, Any]] = []
    covered_count = 0
    for tactic in MITRE_TACTICS_ORDER:
        tech_items = []
        for tech_id, meta in MITRE_TECHNIQUES.items():
            if meta["tactic"] != tactic:
                continue
            mapped_rules = rules_by_tech.get(tech_id, [])
            is_covered = len(mapped_rules) > 0
            if is_covered:
                covered_count += 1
            hit_stats = hits_by_tech.get(tech_id, {"alert_count": 0, "hits": 0})
            tech_items.append(
                {
                    "technique_id": tech_id,
                    "name": meta["name"],
                    "tactic": tactic,
                    "description": meta["description"],
                    "covered": is_covered,
                    "rules": mapped_rules,
                    "alert_count": hit_stats["alert_count"],
                    "total_hits": hit_stats["hits"],
                }
            )
        if tech_items:
            tactics.append({"tactic": tactic, "techniques": tech_items})

    total_catalog = len(MITRE_TECHNIQUES)
    return {
        "total_catalog_techniques": total_catalog,
        "covered_techniques": covered_count,
        "coverage_percent": round((covered_count / total_catalog) * 100.0, 1) if total_catalog else 0.0,
        "tactics": tactics,
    }
