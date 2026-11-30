# SentinelX Threat Model & Security Boundaries

## Protected Assets
- SentinelX FastAPI control plane & SQLite incident store
- Monitored lab endpoints (`fedora-soc-host`, `sentinel-linux-01`, `sentinel-win-01`)
- Detection rules, Threat Intelligence feeds, and API credentials
- Forensic evidence bundles (`incident-response/evidence/`) and chain-of-custody ledger

## Threat Vectors & Implemented Mitigations

| Threat | Mitigation in SentinelX |
|---|---|
| **Prompt Injection via Malicious Logs** | `sanitize_untrusted_text()` in `backend/services/ai_analyst.py` detects and neutralizes instruction-override payloads (`ignore previous instructions`, delimiter escapes, severity spoofing), wraps logs in `<untrusted_telemetry>`, and surfaces `prompt_injection_detected` alerts to analysts. |
| **AI Hallucination of Logs / IDs** | Post-generation grounding validator verifies every cited `event_id`, `alert_id`, and `ioc_id` against the incident's real SQLite context and strips unverified IDs into `hallucinated_ids_filtered`. |
| **Unauthorized Autonomous Containment** | AI Analyst cannot invoke SOAR execution directly. High-impact playbooks (`PB-BLOCK-IP`, `PB-ISOLATE-HOST`, `PB-DISABLE-ACCOUNT`) enter `pending_approval` and require explicit analyst decision. |
| **Out-of-Scope / Self-DoS Containment** | `SOARService._validate_target_safety` blocks public IP addresses outside `SENTINELX_ALLOWED_LAB_CIDRS`, protected SOC IPs (`127.0.0.1`, `10.10.10.10`), protected hosts (`fedora-soc-host`), and privileged accounts (`root`, `administrator`, `shubham`). |
| **Evidence Tampering** | `DFIRService` computes SHA-256 digests on acquisition, writes immutable custody entries, and detects bit-level modifications (`TAMPERED`) upon verification. |
| **Unauthenticated API Access** | `X-API-Key` validation via constant-time `hmac.compare_digest` (configurable via `SENTINELX_ALLOW_UNAUTHENTICATED_DEMO=false` for hardened mode). |
| **Path Traversal in Static Serving** | `backend/main.py` resolves static paths strictly with `candidate.is_relative_to(dist_resolved)`. |
