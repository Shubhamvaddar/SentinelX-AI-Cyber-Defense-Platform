"""Normalize heterogeneous security telemetry (Wazuh, Suricata, Zeek, Sysmon, Linux, Cloud) into SecurityEvent."""

from __future__ import annotations

import json
import uuid
from typing import Any

from backend.database.models import SecurityEvent, utc_now_iso


def _new_event_id() -> str:
    return f"sx-evt-{uuid.uuid4().hex[:12]}"


def _coerce_int(val: Any) -> int | None:
    if val is None or val == "":
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def _normalize_wazuh(raw: dict[str, Any]) -> SecurityEvent:
    rule = raw.get("rule") or {}
    agent = raw.get("agent") or {}
    data = raw.get("data") or {}
    syscheck = raw.get("syscheck") or {}
    win_ev = (data.get("win") or {}).get("eventdata") or {}
    win_sys = (data.get("win") or {}).get("system") or {}

    rule_level = _coerce_int(rule.get("level")) or 5
    severity = max(1, min(10, round((rule_level / 15.0) * 10)))

    desc = str(rule.get("description") or raw.get("full_log") or "")
    groups = [str(g).lower() for g in (rule.get("groups") or [])]

    event_type = "wazuh_alert"
    if "authentication_failed" in groups or "authentication_failures" in groups or "failed" in desc.lower():
        event_type = "authentication_failure"
    elif "authentication_success" in groups:
        event_type = "authentication_success"
    elif syscheck or "syscheck" in groups:
        event_type = "file_integrity_violation"
    elif "sysmon_event1" in groups or str(win_sys.get("eventID")) == "1":
        event_type = "process_creation"

    return SecurityEvent(
        event_id=str(raw.get("event_id") or raw.get("id") or _new_event_id()),
        timestamp=str(raw.get("timestamp") or utc_now_iso()),
        source="wazuh",
        host=str(agent.get("name") or raw.get("host") or "wazuh-agent"),
        source_ip=data.get("srcip") or win_ev.get("sourceIp") or raw.get("source_ip"),
        dest_ip=data.get("dstip") or win_ev.get("destinationIp"),
        dest_port=_coerce_int(data.get("dstport") or win_ev.get("destinationPort")),
        username=data.get("dstuser") or data.get("srcuser") or win_ev.get("user"),
        process_name=win_ev.get("image") or data.get("process_name"),
        parent_process=win_ev.get("parentImage"),
        command_line=win_ev.get("commandLine") or data.get("command"),
        file_path=syscheck.get("path") or win_ev.get("targetFilename"),
        file_hash=syscheck.get("sha256_after") or syscheck.get("md5_after"),
        event_type=event_type,
        severity=severity,
        rule_hint=str(rule.get("id")) if rule.get("id") else None,
        raw_log=str(raw.get("full_log") or json.dumps(raw, ensure_ascii=False)),
        metadata={"wazuh_rule_id": rule.get("id"), "groups": groups, "raw": raw},
        tags=["wazuh", *groups[:4]],
    )


def _normalize_suricata(raw: dict[str, Any]) -> SecurityEvent:
    etype_raw = str(raw.get("event_type") or "flow").lower()
    alert = raw.get("alert") or {}
    dns = raw.get("dns") or {}
    http = raw.get("http") or {}

    if etype_raw == "alert":
        sig = str(alert.get("signature") or "").lower()
        if "scan" in sig:
            event_type = "ids_scan_alert"
        elif "sql" in sig or "traversal" in sig:
            event_type = "web_attack"
        else:
            event_type = "ids_alert"
        suri_sev = _coerce_int(alert.get("severity")) or 2
        severity = {1: 9, 2: 7, 3: 4}.get(suri_sev, 5)
    elif etype_raw == "dns":
        event_type = "suricata_dns"
        severity = 3
    elif etype_raw == "http":
        event_type = "suricata_http"
        severity = 3
    else:
        event_type = "suricata_flow"
        severity = 2

    return SecurityEvent(
        event_id=str(raw.get("event_id") or _new_event_id()),
        timestamp=str(raw.get("timestamp") or utc_now_iso()),
        source="suricata",
        host=str(raw.get("host") or raw.get("sensor") or "sentinel-net-sensor"),
        source_ip=raw.get("src_ip") or raw.get("source_ip"),
        dest_ip=raw.get("dest_ip"),
        dest_port=_coerce_int(raw.get("dest_port")),
        protocol=raw.get("proto"),
        domain=dns.get("rrname") or http.get("hostname"),
        url=http.get("url"),
        event_type=event_type,
        severity=severity,
        rule_hint=str(alert.get("signature_id")) if alert.get("signature_id") else None,
        raw_log=json.dumps(raw, ensure_ascii=False),
        metadata={"suricata_event_type": etype_raw, "alert": alert, "http": http, "dns": dns},
        tags=["suricata", etype_raw],
    )


def _normalize_zeek(raw: dict[str, Any]) -> SecurityEvent:
    query = raw.get("query")
    uri = raw.get("uri")
    host_hdr = raw.get("host_header") or (raw.get("host") if uri else None)

    if query:
        event_type = "zeek_dns"
        severity = 3
    elif uri:
        event_type = "zeek_http"
        severity = 3
    else:
        event_type = "zeek_conn"
        severity = 2

    return SecurityEvent(
        event_id=str(raw.get("event_id") or raw.get("uid") or _new_event_id()),
        timestamp=str(raw.get("timestamp") or raw.get("ts") or utc_now_iso()),
        source="zeek",
        host=str(raw.get("sensor") or raw.get("sensor_host") or "sentinel-zeek-sensor"),
        source_ip=raw.get("id.orig_h") or raw.get("orig_h") or raw.get("source_ip"),
        dest_ip=raw.get("id.resp_h") or raw.get("resp_h") or raw.get("dest_ip"),
        dest_port=_coerce_int(raw.get("id.resp_p") or raw.get("resp_p") or raw.get("dest_port")),
        protocol=raw.get("proto"),
        domain=query or host_hdr,
        url=uri,
        event_type=event_type,
        severity=severity,
        raw_log=json.dumps(raw, ensure_ascii=False),
        metadata={"zeek_uid": raw.get("uid"), "raw": raw},
        tags=["zeek", event_type],
    )


def _normalize_sysmon(raw: dict[str, Any]) -> SecurityEvent:
    ev_id = _coerce_int(raw.get("EventID") or raw.get("event_id_code")) or 1
    etype_map = {
        1: "process_creation",
        3: "network_connection",
        11: "file_created",
        12: "registry_run_key",
        13: "registry_run_key",
        22: "dns_query",
        4624: "windows_logon_success",
        4625: "windows_failed_logon",
    }
    event_type = str(raw.get("event_type") or etype_map.get(ev_id, "sysmon_event"))
    severity = 7 if ev_id in {1, 12, 13, 4625} else 4

    return SecurityEvent(
        event_id=str(raw.get("event_id") or _new_event_id()),
        timestamp=str(raw.get("UtcTime") or raw.get("timestamp") or utc_now_iso()),
        source="sysmon",
        host=str(raw.get("Computer") or raw.get("host") or "sentinel-win-01"),
        source_ip=raw.get("SourceIp") or raw.get("source_ip"),
        dest_ip=raw.get("DestinationIp") or raw.get("dest_ip"),
        dest_port=_coerce_int(raw.get("DestinationPort") or raw.get("dest_port")),
        username=raw.get("User") or raw.get("TargetUserName") or raw.get("username"),
        process_name=raw.get("Image") or raw.get("process_name"),
        parent_process=raw.get("ParentImage") or raw.get("parent_process"),
        command_line=raw.get("CommandLine") or raw.get("command_line"),
        file_path=raw.get("TargetFilename") or raw.get("TargetObject") or raw.get("file_path"),
        file_hash=raw.get("Hashes") or raw.get("file_hash"),
        domain=raw.get("QueryName") or raw.get("domain"),
        event_type=event_type,
        severity=severity,
        rule_hint=f"sysmon_eid_{ev_id}",
        raw_log=json.dumps(raw, ensure_ascii=False),
        metadata={"sysmon_event_id": ev_id, "raw": raw},
        tags=["windows", "sysmon", f"eid:{ev_id}"],
    )


def _normalize_cloud(raw: dict[str, Any]) -> SecurityEvent:
    event_name = str(raw.get("eventName") or raw.get("event_type") or "cloud_audit_event")
    user_id = raw.get("userIdentity") or {}
    mfa_used = (raw.get("additionalEventData") or {}).get("MFAUsed", "Yes")

    event_type = raw.get("event_type") or "cloud_audit"
    severity = 4
    if event_name == "ConsoleLogin" and str(mfa_used).lower() == "no":
        event_type = "cloud_unmfa_login"
        severity = 8
    elif event_name in {"AttachUserPolicy", "PutUserPolicy", "CreateAccessKey", "AttachRolePolicy"}:
        event_type = "cloud_iam_escalation"
        severity = 8
    elif event_name in {"PutBucketAcl", "PutBucketPolicy"}:
        event_type = "cloud_public_bucket"
        severity = 7

    return SecurityEvent(
        event_id=str(raw.get("event_id") or raw.get("eventID") or _new_event_id()),
        timestamp=str(raw.get("eventTime") or raw.get("timestamp") or utc_now_iso()),
        source="cloud_audit",
        host=str(raw.get("host") or raw.get("awsRegion") or "cloud-iam-controlplane"),
        source_ip=raw.get("sourceIPAddress") or raw.get("source_ip"),
        username=user_id.get("userName") or raw.get("username"),
        command_line=f"{event_name} {json.dumps(raw.get('requestParameters') or {})}",
        event_type=event_type,
        severity=severity,
        raw_log=json.dumps(raw, ensure_ascii=False),
        metadata={"cloud_event_name": event_name, "mfa_used": mfa_used, "raw": raw},
        tags=["cloud", "iam", event_name.lower()],
    )


def normalize_event(raw: dict[str, Any], source_hint: str | None = None) -> SecurityEvent:
    """Detect telemetry format and convert into a canonical SecurityEvent."""
    src = (source_hint or raw.get("source") or "").lower()

    if src == "wazuh" or ("rule" in raw and "agent" in raw):
        return _normalize_wazuh(raw)
    if src == "suricata" or ("src_ip" in raw and "event_type" in raw and ("alert" in raw or "proto" in raw)):
        return _normalize_suricata(raw)
    if src == "zeek" or "id.orig_h" in raw or "orig_h" in raw or ("uid" in raw and "query" in raw):
        return _normalize_zeek(raw)
    if src == "sysmon" or "EventID" in raw or "CommandLine" in raw or "Image" in raw:
        return _normalize_sysmon(raw)
    if src == "cloud_audit" or "eventName" in raw or "userIdentity" in raw:
        return _normalize_cloud(raw)

    # Canonical SentinelX schema
    payload = dict(raw)
    if not payload.get("event_id"):
        payload["event_id"] = _new_event_id()
    if not payload.get("timestamp"):
        payload["timestamp"] = utc_now_iso()
    if not payload.get("raw_log"):
        payload["raw_log"] = json.dumps(raw, ensure_ascii=False)
    if source_hint and not payload.get("source"):
        payload["source"] = source_hint
    return SecurityEvent.model_validate(payload)
