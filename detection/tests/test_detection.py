"""Unit tests for SentinelX Sigma YAML rules and DetectionEngine."""

from __future__ import annotations

from pathlib import Path

from backend.correlation.normalizer import normalize_event
from detection.engine import DetectionEngine
from tests.simulations.scenarios import (
    benign_baseline_events,
    scenario_a_ssh_brute_force,
    scenario_b_network_recon,
    scenario_c_suspicious_powershell,
    scenario_d_file_integrity_violation,
    scenario_e_suspicious_dns,
    scenario_g_web_sqli,
    scenario_h_cloud_iam,
)

SIGMA_DIR = Path(__file__).resolve().parents[1] / "sigma"


def _eval_batch(engine: DetectionEngine, raw_events: list[dict]) -> list[str]:
    triggered: list[str] = []
    for raw in raw_events:
        ev = normalize_event(raw)
        for m in engine.evaluate(ev):
            triggered.append(m.rule.rule_id)
    return triggered


def test_all_rules_loaded() -> None:
    engine = DetectionEngine(SIGMA_DIR)
    rule_ids = {r.rule_id for r in engine.rules}
    assert len(engine.rules) >= 12
    assert {"SX-RULE-001", "SX-RULE-002", "SX-RULE-004", "SX-RULE-005", "SX-RULE-006", "SX-RULE-007"} <= rule_ids


def test_scenarios_trigger_expected_rules() -> None:
    engine = DetectionEngine(SIGMA_DIR)

    assert "SX-RULE-001" in _eval_batch(engine, scenario_a_ssh_brute_force())
    engine.reset_state()
    assert "SX-RULE-004" in _eval_batch(engine, scenario_b_network_recon())
    engine.reset_state()
    assert "SX-RULE-005" in _eval_batch(engine, scenario_c_suspicious_powershell())
    engine.reset_state()
    assert "SX-RULE-006" in _eval_batch(engine, scenario_d_file_integrity_violation())
    engine.reset_state()
    assert "SX-RULE-007" in _eval_batch(engine, scenario_e_suspicious_dns())
    engine.reset_state()
    assert "SX-RULE-008" in _eval_batch(engine, scenario_g_web_sqli())
    engine.reset_state()
    assert "SX-RULE-011" in _eval_batch(engine, scenario_h_cloud_iam())


def test_sequence_rule_login_after_brute_force() -> None:
    engine = DetectionEngine(SIGMA_DIR)
    events = [
        {"source_ip": "198.51.100.44", "host": "sentinel-linux-01", "event_type": "authentication_failure"},
        {"source_ip": "198.51.100.44", "host": "sentinel-linux-01", "event_type": "authentication_failure"},
        {"source_ip": "198.51.100.44", "host": "sentinel-linux-01", "event_type": "authentication_failure"},
        {"source_ip": "198.51.100.44", "host": "sentinel-linux-01", "event_type": "authentication_success"},
    ]
    triggered = _eval_batch(engine, events)
    assert "SX-RULE-002" in triggered


def test_benign_traffic_zero_false_positives() -> None:
    engine = DetectionEngine(SIGMA_DIR)
    triggered = _eval_batch(engine, benign_baseline_events())
    assert triggered == []


def test_campus_rules_typosquat_and_cryptominer() -> None:
    from tests.simulations.campus_scenarios import (
        campus_b_gpu_ssh_cryptominer,
        campus_c_typosquat_phish_dns,
    )

    engine = DetectionEngine(SIGMA_DIR)
    # Legitimate official domain query must NOT trigger SX-RULE-013
    benign_dns = [{"source": "zeek", "sensor": "campus-win-lab-01.campus.lab", "query": "lms.iiitdwd.ac.in"}]
    assert _eval_batch(engine, benign_dns) == []

    # Lookalike phishing query must trigger SX-RULE-013
    assert "SX-RULE-013" in _eval_batch(engine, campus_c_typosquat_phish_dns())
    engine.reset_state()
    assert "SX-RULE-014" in _eval_batch(engine, campus_b_gpu_ssh_cryptominer())
