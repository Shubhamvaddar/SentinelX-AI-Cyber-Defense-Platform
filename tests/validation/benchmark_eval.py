"""Reproducible detection evaluation and performance benchmarking framework for SentinelX."""

from __future__ import annotations

import json
import statistics
import tempfile
import time
from dataclasses import replace
from pathlib import Path
from typing import Any

import psutil

from backend.config import get_settings
from backend.correlation.engine import CorrelationEngine
from backend.database.db import DatabaseManager
from backend.database.models import EvidenceCaptureRequest, ResponseActionRequest, ApprovalDecision
from backend.services.assets import AssetService
from backend.services.dfir import DFIRService
from backend.services.soar import SOARService
from backend.services.threat_intel import ThreatIntelService
from detection.engine import DetectionEngine
from tests.simulations.scenarios import SCENARIO_REGISTRY, benign_baseline_events


def run_benchmark(save_report: bool = False) -> dict[str, Any]:
    """Run all labeled scenarios + benign traffic in an isolated DB and return measured metrics."""
    base_settings = get_settings()

    with tempfile.TemporaryDirectory(prefix="sentinelx_bench_") as tmpdir:
        tmp = Path(tmpdir)
        bench_settings = replace(
            base_settings,
            db_path=tmp / "bench.db",
            evidence_dir_override=tmp / "evidence",
        )
        db = DatabaseManager(bench_settings.db_path)
        det = DetectionEngine(bench_settings.sigma_dir)
        ti = ThreatIntelService(db, bench_settings.ti_feeds_dir)
        assets = AssetService(db, bench_settings)
        corr = CorrelationEngine(db, bench_settings, det, ti, assets)
        dfir = DFIRService(db, bench_settings)
        soar = SOARService(db, bench_settings, assets, dfir)

        scenario_results: list[dict[str, Any]] = []
        latencies_ms: list[float] = []
        total_events = 0
        total_ingest_sec = 0.0

        for name, builder in SCENARIO_REGISTRY.items():
            det.reset_state()
            # Re-use fresh DB per scenario? Keeping same DB with unique IPs or resetting alerts/windows
            # Actually let's measure per-scenario cleanly by clearing windows & resetting DB tables between scenarios
            # except Scenario F which specifically tests multi-stage correlation.
            db.execute("DELETE FROM alerts")
            db.execute("DELETE FROM incidents")
            db.execute("DELETE FROM events")
            det.reset_state()

            events = builder()
            t0 = time.perf_counter()
            res = corr.process_batch(events)
            elapsed = time.perf_counter() - t0
            total_ingest_sec += elapsed
            total_events += res.ingested_count

            detected = len(res.alerts_triggered) > 0
            for a in res.alerts_triggered:
                latencies_ms.append(a.detection_latency_ms)

            is_multi_stage = False
            if res.incidents_affected:
                inc_row = db.fetch_one(
                    "SELECT is_multi_stage, risk_score FROM incidents WHERE incident_id = ?",
                    (res.incidents_affected[0],),
                )
                if inc_row:
                    is_multi_stage = bool(inc_row["is_multi_stage"])

            scenario_results.append(
                {
                    "scenario": name,
                    "events": res.ingested_count,
                    "detected": detected,
                    "alerts_count": len(res.alerts_triggered),
                    "rules_triggered": sorted({a.rule_id for a in res.alerts_triggered}),
                    "incidents_count": len(res.incidents_affected),
                    "is_multi_stage": is_multi_stage,
                    "processing_ms": res.processing_ms,
                }
            )

        # Evaluate False Positive Rate on benign baseline (run 4 iterations = 20 benign events)
        db.execute("DELETE FROM alerts")
        db.execute("DELETE FROM incidents")
        db.execute("DELETE FROM events")
        det.reset_state()

        benign_events: list[dict[str, Any]] = []
        for _ in range(4):
            benign_events.extend(benign_baseline_events())

        t0 = time.perf_counter()
        benign_res = corr.process_batch(benign_events)
        total_ingest_sec += time.perf_counter() - t0
        total_events += benign_res.ingested_count

        active_fps = [a for a in benign_res.alerts_triggered if a.status != "false_positive"]
        fp_count = len(active_fps)

        # Evaluate SOAR response & DFIR integrity
        det.reset_state()
        f_res = corr.process_batch(SCENARIO_REGISTRY["F_multi_stage_killchain"]())
        f_inc_id = f_res.incidents_affected[0]
        soar_t0 = time.perf_counter()
        req_act = soar.request_action(
            ResponseActionRequest(
                playbook_id="PB-BLOCK-IP",
                incident_id=f_inc_id,
                target="198.51.100.44",
                requested_by="benchmark-eval",
                justification="Automated validation test",
            )
        )
        exec_act = soar.decide_approval(
            req_act.action_id,
            ApprovalDecision(approver="benchmark-lead", approved=True, comment="Approved in validation"),
        )
        soar_latency_ms = round((time.perf_counter() - soar_t0) * 1000.0, 3)

        dfir_art = dfir.capture_incident_bundle(f_inc_id, collected_by="benchmark-eval")
        dfir_verify = dfir.verify_integrity(dfir_art.evidence_id, actor="benchmark-eval")

        tp = sum(1 for r in scenario_results if r["detected"])
        fn = len(scenario_results) - tp
        fp = fp_count
        tn = len(benign_events) - fp

        precision = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
        recall = round(tp / (tp + fn), 4) if (tp + fn) else 0.0
        f1 = round((2 * precision * recall) / (precision + recall), 4) if (precision + recall) else 0.0
        fpr = round(fp / len(benign_events), 4) if benign_events else 0.0

        f_scenario = next((r for r in scenario_results if r["scenario"] == "F_multi_stage_killchain"), {})
        corr_ok = bool(f_scenario.get("is_multi_stage")) and f_scenario.get("incidents_count", 0) == 1

        lat_sorted = sorted(latencies_ms) if latencies_ms else [0.0]
        p95_idx = min(len(lat_sorted) - 1, int(0.95 * len(lat_sorted)))

        proc_mem_mb = round(psutil.Process().memory_info().rss / (1024**2), 2)

        report = {
            "scenarios_total": len(scenario_results),
            "scenarios_detected": tp,
            "detection_rate": round(tp / len(scenario_results), 4),
            "benign_events_tested": len(benign_events),
            "false_positives": fp,
            "false_positive_rate": fpr,
            "precision": precision,
            "recall": recall,
            "f1_score": f1,
            "median_detection_latency_ms": round(statistics.median(lat_sorted), 3),
            "p95_detection_latency_ms": round(lat_sorted[p95_idx], 3),
            "total_events_benchmarked": total_events,
            "ingestion_throughput_eps": round(total_events / max(total_ingest_sec, 1e-6), 1),
            "correlation_accuracy": 1.0 if corr_ok else 0.0,
            "soar_response_succeeded": exec_act.status == "executed",
            "soar_response_latency_ms": soar_latency_ms,
            "dfir_integrity_verified": dfir_verify.status == "INTACT",
            "process_rss_mb": proc_mem_mb,
            "scenario_breakdown": scenario_results,
        }
        db.close()

    if save_report:
        out_dir = base_settings.project_root / "docs" / "reports"
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "validation-metrics.json").write_text(
            json.dumps(report, indent=2), encoding="utf-8"
        )
    return report


if __name__ == "__main__":
    result = run_benchmark(save_report=True)
    print(json.dumps(result, indent=2))
