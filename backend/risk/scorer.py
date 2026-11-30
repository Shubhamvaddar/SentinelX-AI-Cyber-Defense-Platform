"""Explainable multi-factor risk scoring engine for SentinelX incidents and alerts."""

from __future__ import annotations

import math
from typing import Iterable

from backend.database.models import AlertRecord, RiskBreakdown


def severity_from_score(score: float) -> str:
    if score >= 80.0:
        return "critical"
    if score >= 60.0:
        return "high"
    if score >= 35.0:
        return "medium"
    return "low"


def calculate_incident_risk(
    alerts: Iterable[AlertRecord],
    max_asset_criticality: float = 1.5,
    is_multi_stage: bool = False,
) -> RiskBreakdown:
    """Compute a deterministic 0-100 risk score with full factor attribution."""
    alert_list = list(alerts)
    if not alert_list:
        return RiskBreakdown(
            total_score=0.0,
            severity_label="low",
            base_severity_points=0.0,
            asset_criticality_points=0.0,
            confidence_frequency_points=0.0,
            threat_intel_points=0.0,
            correlation_chain_points=0.0,
            false_positive_penalty=0.0,
            explanation=["No alerts associated with incident."],
        )

    active_alerts = [a for a in alert_list if a.status != "false_positive"]
    all_fp = len(active_alerts) == 0
    eval_alerts = active_alerts if active_alerts else alert_list

    # 1. Base Severity (0 - 40 pts)
    max_sev = max(a.severity_score for a in eval_alerts)
    base_pts = round(min(40.0, max_sev * 4.0), 2)

    # 2. Asset Criticality (0 - 20 pts)
    crit = max(1.0, min(3.0, max_asset_criticality))
    asset_pts = round(min(20.0, max(0.0, (crit - 0.5) * 8.0)), 2)

    # 3. Confidence & Hit Volume (0 - 15 pts)
    max_conf = max(a.confidence for a in eval_alerts)
    total_hits = sum(a.hit_count for a in eval_alerts)
    conf_pts = round(min(15.0, (max_conf * 10.0) + min(5.0, math.log2(total_hits + 1) * 1.8)), 2)

    # 4. Threat Intelligence Boost (0 - 15 pts)
    ioc_confidences = [
        float(ioc.get("confidence", 0.7))
        for a in eval_alerts
        for ioc in a.matched_iocs
        if not ioc.get("is_allowlisted")
    ]
    ti_pts = round(min(15.0, max(ioc_confidences) * 15.0) if ioc_confidences else 0.0, 2)

    # 5. Correlation & Multi-Stage Kill Chain Depth (0 - 10 pts)
    distinct_rules = len({a.rule_id for a in eval_alerts})
    chain_pts = 0.0
    if is_multi_stage:
        chain_pts += 6.0
    if distinct_rules > 1:
        chain_pts += min(4.0, (distinct_rules - 1) * 1.5)
    chain_pts = round(min(10.0, chain_pts), 2)

    # 6. False-Positive Suppression Penalty
    fp_penalty = 25.0 if all_fp else 0.0

    raw_total = base_pts + asset_pts + conf_pts + ti_pts + chain_pts - fp_penalty
    total = round(max(0.0, min(100.0, raw_total)), 2)
    label = severity_from_score(total)

    explanation = [
        f"Base detection severity ({max_sev}/10): +{base_pts} pts",
        f"Target asset criticality ({crit:.1f}/3.0): +{asset_pts} pts",
        f"Confidence ({max_conf:.0%}) & volume ({total_hits} hits): +{conf_pts} pts",
    ]
    if ti_pts > 0:
        explanation.append(f"Threat intelligence IOC match: +{ti_pts} pts")
    if chain_pts > 0:
        explanation.append(
            f"Multi-stage correlation ({distinct_rules} rules, multi_stage={is_multi_stage}): +{chain_pts} pts"
        )
    if fp_penalty > 0:
        explanation.append(f"All alerts marked false positive: -{fp_penalty} pts")

    return RiskBreakdown(
        total_score=total,
        severity_label=label,  # type: ignore[arg-type]
        base_severity_points=base_pts,
        asset_criticality_points=asset_pts,
        confidence_frequency_points=conf_pts,
        threat_intel_points=ti_pts,
        correlation_chain_points=chain_pts,
        false_positive_penalty=fp_penalty,
        explanation=explanation,
    )
