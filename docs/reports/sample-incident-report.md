# Sample Incident & DFIR Report — Multi-Stage Kill Chain

- **Scenario:** Scenario F (Reconnaissance -> SSH Brute Force -> Successful Login -> Cron Persistence)
- **Risk Score:** Evaluated dynamically via `backend/risk/scorer.py` (Base Severity + Asset Criticality + Confidence/Hits + Threat Intel IOC Match + Multi-Stage Correlation)
- **MITRE ATT&CK Techniques:** `T1046` (Network Service Discovery), `T1110.001` (Brute Force), `T1078` (Valid Accounts), `T1053.003` (Scheduled Task/Job: Cron), `T1071.001` (IOC Match)

## Timeline Progression
1. **Discovery (`T1046`):** 9 distinct TCP destination port probes from `198.51.100.44` against `10.10.10.20` (`SX-RULE-004`).
2. **Credential Access (`T1110.001`):** 5 rapid failed SSH authentication attempts targeting `lab_operator` (`SX-RULE-001`).
3. **Initial Access (`T1078`):** Successful SSH login correlated immediately after repeated failures from `198.51.100.44` (`SX-RULE-002`).
4. **Persistence (`T1053.003`):** Unauthorized cron entry created at `/etc/cron.d/sentinel_sim_persist` (`SX-RULE-010`).

## AI Analyst & SOAR Containment
- AI investigation cites verified `event_id`s and `alert_id`s, highlights IOC reputation hit on `198.51.100.44`, and recommends `PB-BLOCK-IP` and `PB-ISOLATE-HOST` with `requires_human_approval: true`.
- Analyst approves containment, DFIR bundle is hashed with SHA-256 (`INTACT`), and rollback instructions are logged in `audit_logs`.
