"""SentinelX Detection Engine: Sigma YAML parser and stateful correlation evaluator."""

from __future__ import annotations

import math
import re
import threading
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from backend.database.models import SecurityEvent


def _parse_ts(ts_str: str) -> float:
    try:
        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return datetime.now(timezone.utc).timestamp()


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy (bits/char) of a string."""
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def longest_domain_label(domain: str) -> str:
    """Return the longest dot-separated label of a hostname/domain."""
    labels = [part for part in domain.strip(".").split(".") if part]
    return max(labels, key=len) if labels else ""


@dataclass
class DetectionRule:
    """Parsed Sigma-compatible detection rule."""

    rule_id: str
    title: str
    description: str
    status: str
    severity: str
    severity_score: int
    confidence: float
    mitre_tactic: str | None
    mitre_technique: str | None
    detection: dict[str, Any]
    falsepositives: list[str] = field(default_factory=list)
    file_path: str = ""


@dataclass
class RuleMatch:
    """Output emitted when a detection rule fires."""

    rule: DetectionRule
    matched_event_ids: list[str]
    details: dict[str, Any] = field(default_factory=dict)


class DetectionEngine:
    """Loads Sigma YAML rules and evaluates single-event, threshold, and sequence detections."""

    def __init__(self, sigma_dir: str | Path) -> None:
        self.sigma_dir = Path(sigma_dir)
        self._lock = threading.RLock()
        self.rules: list[DetectionRule] = []
        # Stateful windows: rule_id -> key_tuple -> deque[(ts, event_id, value)]
        self._threshold_windows: dict[str, dict[tuple[Any, ...], deque[tuple[float, str, Any]]]] = (
            defaultdict(lambda: defaultdict(deque))
        )
        # Recent prior events for sequence rules: (event_type, key_tuple) -> deque[(ts, event_id)]
        self._sequence_history: dict[tuple[str, tuple[Any, ...]], deque[tuple[float, str]]] = (
            defaultdict(deque)
        )
        self.load_rules()

    def reset_state(self) -> None:
        """Clear stateful sliding-window buffers (useful between benchmark/test runs)."""
        with self._lock:
            self._threshold_windows.clear()
            self._sequence_history.clear()

    def load_rules(self) -> list[DetectionRule]:
        """Load all *.yml / *.yaml Sigma rules from sigma_dir."""
        loaded: list[DetectionRule] = []
        if self.sigma_dir.exists():
            for path in sorted(self.sigma_dir.glob("*.y*ml")):
                with path.open("r", encoding="utf-8") as fh:
                    raw = yaml.safe_load(fh)
                if not isinstance(raw, dict) or "id" not in raw:
                    continue
                mitre = raw.get("mitre") or {}
                loaded.append(
                    DetectionRule(
                        rule_id=str(raw["id"]),
                        title=str(raw.get("title", raw["id"])),
                        description=str(raw.get("description", "")),
                        status=str(raw.get("status", "stable")),
                        severity=str(raw.get("severity", "medium")).lower(),
                        severity_score=int(raw.get("severity_score", 5)),
                        confidence=float(raw.get("confidence", 0.8)),
                        mitre_tactic=mitre.get("tactic"),
                        mitre_technique=mitre.get("technique"),
                        detection=raw.get("detection") or {},
                        falsepositives=list(raw.get("falsepositives") or []),
                        file_path=str(path),
                    )
                )
        with self._lock:
            self.rules = loaded
        return loaded

    def get_rule_summaries(self) -> list[dict[str, Any]]:
        """Return rule catalog metadata for API & MITRE coverage."""
        return [
            {
                "rule_id": r.rule_id,
                "title": r.title,
                "description": r.description,
                "status": r.status,
                "severity": r.severity,
                "severity_score": r.severity_score,
                "confidence": r.confidence,
                "mitre_tactic": r.mitre_tactic,
                "mitre_technique": r.mitre_technique,
                "falsepositives": r.falsepositives,
                "file_path": r.file_path,
            }
            for r in self.rules
        ]

    @staticmethod
    def _get_field_value(event: SecurityEvent, field_name: str) -> Any:
        if hasattr(event, field_name):
            return getattr(event, field_name)
        return event.metadata.get(field_name)

    def _match_field_spec(self, val: Any, spec: Any) -> bool:
        if val is None:
            return False
        if isinstance(spec, dict):
            s_val = str(val)
            s_lower = s_val.lower()
            if "equals" in spec and val != spec["equals"]:
                return False
            if "in" in spec:
                candidates = spec["in"]
                if isinstance(val, str):
                    if s_lower not in {str(c).lower() for c in candidates}:
                        return False
                elif val not in candidates:
                    return False
            if "contains" in spec and str(spec["contains"]).lower() not in s_lower:
                return False
            if "contains_any" in spec:
                if not any(str(item).lower() in s_lower for item in spec["contains_any"]):
                    return False
            if "regex" in spec:
                if not re.search(str(spec["regex"]), s_val):
                    return False
            if "min_length" in spec and len(s_val) < int(spec["min_length"]):
                return False
            if "min_entropy" in spec:
                label = longest_domain_label(s_val) if "." in s_val else s_val
                if len(label) < 16:
                    return False
                if shannon_entropy(label.lower()) < float(spec["min_entropy"]):
                    return False
            if "gt" in spec:
                try:
                    if float(val) <= float(spec["gt"]):
                        return False
                except (TypeError, ValueError):
                    return False
            if "lt" in spec:
                try:
                    if float(val) >= float(spec["lt"]):
                        return False
                except (TypeError, ValueError):
                    return False
            return True
        if isinstance(val, str) and isinstance(spec, str):
            return val.lower() == spec.lower()
        return val == spec

    def _evaluate_condition_block(
        self,
        rule: DetectionRule,
        event: SecurityEvent,
        block: Any,
        context_out: dict[str, Any],
    ) -> bool:
        if not isinstance(block, dict):
            return False

        if "all_of" in block:
            items = block["all_of"]
            if not isinstance(items, list) or not items:
                return False
            # Evaluate field conditions before stateful aggregation so unrelated events don't enter window
            stateless = [item for item in items if not (isinstance(item, dict) and "aggregation" in item)]
            stateful = [item for item in items if isinstance(item, dict) and "aggregation" in item]
            for item in stateless:
                if not self._evaluate_condition_block(rule, event, item, context_out):
                    return False
            for item in stateful:
                if not self._evaluate_aggregation(rule, event, item["aggregation"], context_out):
                    return False
            return True

        if "any_of" in block:
            items = block["any_of"]
            if not isinstance(items, list):
                return False
            for item in items:
                local_ctx: dict[str, Any] = {}
                if self._evaluate_condition_block(rule, event, item, local_ctx):
                    context_out.update(local_ctx)
                    return True
            return False

        if "aggregation" in block:
            return self._evaluate_aggregation(rule, event, block["aggregation"], context_out)

        for field_name, spec in block.items():
            val = self._get_field_value(event, field_name)
            if not self._match_field_spec(val, spec):
                return False
        return True

    def _evaluate_aggregation(
        self,
        rule: DetectionRule,
        event: SecurityEvent,
        agg: dict[str, Any],
        context_out: dict[str, Any],
    ) -> bool:
        agg_type = agg.get("type", "threshold")
        group_fields = agg.get("group_by") or ["host"]
        key_values = tuple(self._get_field_value(event, f) for f in group_fields)
        if any(v is None for v in key_values):
            return False

        now_ts = _parse_ts(event.timestamp)
        window_sec = int(agg.get("timeframe_seconds", 60))
        threshold = int(agg.get("threshold", 5))
        distinct_field = agg.get("distinct_field")
        distinct_val = (
            self._get_field_value(event, distinct_field) if distinct_field else event.event_id
        )
        if distinct_field and distinct_val is None:
            return False

        buf = self._threshold_windows[rule.rule_id][key_values]
        buf.append((now_ts, event.event_id, distinct_val))
        cutoff = now_ts - window_sec
        while buf and buf[0][0] < cutoff:
            buf.popleft()

        if agg_type == "distinct_threshold":
            distinct_items = {entry[2] for entry in buf}
            count = len(distinct_items)
        else:
            count = len(buf)

        if count >= threshold:
            context_out["matched_event_ids"] = [entry[1] for entry in buf]
            context_out["aggregation_count"] = count
            context_out["threshold"] = threshold
            context_out["timeframe_seconds"] = window_sec
            return True
        return False

    def _evaluate_sequence(
        self,
        rule: DetectionRule,
        event: SecurityEvent,
        seq: dict[str, Any],
        context_out: dict[str, Any],
    ) -> bool:
        prior_types = seq.get("prior_event_types") or []
        min_prior = int(seq.get("min_prior_count", 1))
        match_fields = seq.get("match_on") or ["source_ip"]
        window_sec = int(seq.get("timeframe_seconds", 300))

        key_vals = tuple(self._get_field_value(event, f) for f in match_fields)
        if any(v is None for v in key_vals):
            return False

        now_ts = _parse_ts(event.timestamp)
        cutoff = now_ts - window_sec
        prior_ids: list[str] = []
        for ptype in prior_types:
            hist = self._sequence_history.get((ptype.lower(), key_vals))
            if not hist:
                continue
            while hist and hist[0][0] < cutoff:
                hist.popleft()
            prior_ids.extend(eid for _, eid in hist)

        if len(prior_ids) >= min_prior:
            context_out["matched_event_ids"] = prior_ids + [event.event_id]
            context_out["prior_failure_count"] = len(prior_ids)
            return True
        return False

    def _record_sequence_history(self, event: SecurityEvent) -> None:
        ts = _parse_ts(event.timestamp)
        etype = event.event_type.lower()
        # Index by common correlation keys so sequence rules can look up fast
        candidate_keys = [
            ("source_ip", "host"),
            ("source_ip",),
            ("username", "host"),
            ("host",),
        ]
        for fields in candidate_keys:
            vals = tuple(self._get_field_value(event, f) for f in fields)
            if all(v is not None for v in vals):
                buf = self._sequence_history[(etype, vals)]
                buf.append((ts, event.event_id))
                if len(buf) > 500:
                    buf.popleft()

    def evaluate(self, event: SecurityEvent) -> list[RuleMatch]:
        """Evaluate all loaded detection rules against a normalized SecurityEvent."""
        matches: list[RuleMatch] = []
        with self._lock:
            for rule in self.rules:
                det = rule.detection
                if not det:
                    continue

                # Check exclusions first
                exclude_block = det.get("exclude")
                if exclude_block and self._evaluate_condition_block(
                    rule, event, exclude_block, {}
                ):
                    continue

                ctx: dict[str, Any] = {}
                matched = False

                if "match" in det:
                    matched = self._evaluate_condition_block(rule, event, det["match"], ctx)
                    if matched and "aggregation" in det:
                        matched = self._evaluate_aggregation(
                            rule, event, det["aggregation"], ctx
                        )
                    if matched and "sequence" in det:
                        matched = self._evaluate_sequence(rule, event, det["sequence"], ctx)
                elif "any_of" in det or "all_of" in det:
                    matched = self._evaluate_condition_block(rule, event, det, ctx)

                if matched:
                    event_ids = ctx.pop("matched_event_ids", [event.event_id])
                    if event.event_id not in event_ids:
                        event_ids.append(event.event_id)
                    matches.append(
                        RuleMatch(
                            rule=rule,
                            matched_event_ids=event_ids,
                            details=ctx,
                        )
                    )

            # Record current event for future sequence rules after evaluating
            self._record_sequence_history(event)

        return matches
