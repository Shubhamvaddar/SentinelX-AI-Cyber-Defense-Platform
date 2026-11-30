"""Network log ingestion utilities for Suricata eve.json and Zeek JSON logs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def parse_ndjson_file(path: str | Path, source_hint: str, limit: int = 500) -> list[dict[str, Any]]:
    """Read newline-delimited JSON telemetry from Suricata eve.json or Zeek JSON logs."""
    p = Path(path)
    if not p.exists():
        return []
    events: list[dict[str, Any]] = []
    with p.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                obj.setdefault("source", source_hint)
                events.append(obj)
                if len(events) >= limit:
                    break
    return events
