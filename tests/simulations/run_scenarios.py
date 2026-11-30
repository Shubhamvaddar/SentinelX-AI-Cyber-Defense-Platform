"""CLI runner to execute SentinelX Scenarios A–H against a live or local SentinelX engine."""

from __future__ import annotations

import argparse
import json

from backend.config import get_settings
from backend.correlation.engine import CorrelationEngine
from backend.database.db import DatabaseManager
from backend.services.assets import AssetService
from backend.services.threat_intel import ThreatIntelService
from detection.engine import DetectionEngine
from tests.simulations.scenarios import SCENARIO_REGISTRY


def main() -> None:
    parser = argparse.ArgumentParser(description="Run SentinelX isolated lab attack simulations.")
    parser.add_argument(
        "--scenario",
        default="all",
        choices=["all", *SCENARIO_REGISTRY.keys()],
        help="Scenario to replay into SentinelX database.",
    )
    args = parser.parse_args()

    settings = get_settings()
    db = DatabaseManager(settings.db_path)
    det = DetectionEngine(settings.sigma_dir)
    ti = ThreatIntelService(db, settings.ti_feeds_dir)
    assets = AssetService(db, settings)
    corr = CorrelationEngine(db, settings, det, ti, assets)

    selected = list(SCENARIO_REGISTRY.keys()) if args.scenario == "all" else [args.scenario]
    summary = []
    for name in selected:
        events = SCENARIO_REGISTRY[name]()
        res = corr.process_batch(events)
        summary.append(
            {
                "scenario": name,
                "ingested": res.ingested_count,
                "alerts": [a.rule_id for a in res.alerts_triggered],
                "incidents": res.incidents_affected,
                "processing_ms": res.processing_ms,
            }
        )
    db.close()
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
