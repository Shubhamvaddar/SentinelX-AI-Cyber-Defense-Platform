# SentinelX Campus SOC Architecture & Pilot Deployment Proposal
**Target Institution (Proposed):** Indian Institute of Information Technology, Dharwad (`iiitdwd.ac.in`)  
**Status:** Offline Campus-Mirrored Simulation Implemented (`.campus.lab` / `10.20.10.0/24`); **Production Campus Deployment Requires Formal IT & Faculty Authorization**

---

## 1. Executive Summary
Academic institutions face distinct cyber threats across heterogeneous assets: student compute/GPU servers (SSH brute-forcing & cryptojacking), academic web portals/LMS (credential stuffing & SQLi probes), campus identity providers/SSO, and targeted phishing campaigns impersonating institutional domains (`iiitdwd.ac.in` lookalikes).

This document defines:
1. **The Offline Campus Simulation Profile** already runnable inside SentinelX (`10.20.10.0/24`, zero traffic sent to live `iiitdwd.ac.in` infrastructure).
2. **A Safe, Zero-Disruption Pilot Architecture** for proposing supervised defensive deployment to the IIIT Dharwad IT/Network Administration team.

---

## 2. Campus Assets & Threat Coverage

| Simulated Asset (`.campus.lab`) | Real Campus Equivalent | Monitored Telemetry | Primary Threats Detected |
|---|---|---|---|
| `campus-portal-01.campus.lab` (`10.20.10.10`) | Academic ERP / LMS Web Portal | Nginx/Apache logs, Suricata HTTP | Port scans (`SX-RULE-004`), SQLi & traversal probes (`SX-RULE-008`) |
| `campus-auth-sso.campus.lab` (`10.20.10.20`) | Campus LDAP / SSO / RADIUS | Identity & Linux `auditd` logs | Un-MFA admin login (`SX-RULE-011`), privilege escalation (`SX-RULE-003`) |
| `campus-gpu-lab-01.campus.lab` (`10.20.10.30`) | Research / Student GPU Compute Node | `sshd` logs, `auditd`, process events | SSH brute force (`SX-RULE-001`), compromise (`SX-RULE-002`), cryptomining (`SX-RULE-014`) |
| `campus-win-lab-01.campus.lab` (`10.20.10.40`) | Campus Admin / Lab Workstations | Windows Sysmon + Zeek DNS | Encoded PowerShell (`SX-RULE-005`), lookalike phishing domains (`SX-RULE-013`) |

---

## 3. Passive, Zero-Impact Campus Deployment Architecture

```mermaid
flowchart LR
    SPAN["Core Switch SPAN / TAP (Read-Only Mirror)"] --> NSM["Suricata + Zeek Sensor Node"]
    LAB["Authorized Lab Servers (Wazuh Agent / Auditd / Sysmon)"] -->|"TLS + API Key"| SX["SentinelX SOC Core (Management VLAN)"]
    WEB["Web Portal / SSO Logs (Fluent Bit / Vector)"] -->|"TLS + API Key"| SX
    NSM -->|"eve.json & DNS JSON"| SX
    SX --> UI["SOC Analysts / IT Admins (VPN-Restricted UI)"]
```

### Why This Design Protects Campus Uptime
- **Out-of-Band Monitoring:** Network sensors inspect a read-only SPAN copy of traffic—no inline packet dropping (`IDS`, not inline `IPS`) during pilot phases.
- **No Unapproved Automated Blocking:** All high-impact SOAR actions (`PB-BLOCK-IP`, `PB-ISOLATE-HOST`, `PB-DISABLE-ACCOUNT`) remain gated behind `pending_approval` and human IT administrator sign-off.
- **Strict Target Allowlists:** Core campus infrastructure (DNS resolvers, gateways, identity servers, LMS web servers) must be placed in `SENTINELX_PROTECTED_IPS` and `PROTECTED_HOSTS` to prevent accidental self-isolation.
- **Privacy & Student PII Protection:** Log forwarders strip session cookies, passwords, and personal payload bodies before ingestion; access to the dashboard requires SSO/RBAC restricted to authorized SOC/IT personnel.

---

## 4. Phased Pilot Rollout Plan (Subject to IT Approval)

1. **Phase 0 — Offline Campus Mirror (Completed Locally):**
   - Demonstrate end-to-end detection, correlation, AI triage, approval-gated SOAR, and SHA-256 DFIR evidence integrity using the isolated `.campus.lab` profile (`POST /api/system/simulate-campus`).
2. **Phase 1 — Supervised Sandbox (2 Weeks):**
   - Deploy SentinelX on one dedicated campus VM inside an isolated cybersecurity lab VLAN with 2–3 test endpoints (Linux + Windows).
   - Migrate SQLite (`db.py`) to PostgreSQL + Redis and enforce TLS (`Nginx`/`Caddy`) + `SENTINELX_ALLOW_UNAUTHENTICATED_DEMO=false`.
3. **Phase 2 — Read-Only Shadow Telemetry (2–4 Weeks):**
   - Collect anonymized logs from a single authorized department server or honeypot/web testbed in `dry_run` SOAR mode.
   - Tune false positives against real campus traffic patterns (e.g., authorized vulnerability scans, scheduled backups, `apt`/`dnf` mirrors).
4. **Phase 3 — Operational Pilot (IT-Owned):**
   - Hand administrative credentials and approval authority to IIIT Dharwad IT Systems Administrators, integrate Slack/Email/Jira alerting, and maintain scheduled DFIR integrity audits.

---

## 5. Rules of Engagement (RoE) & Authorization Sign-Off Template

Before connecting SentinelX to any live `iiitdwd.ac.in` system or running purple-team validation:
- **Authorized Scope (IPs/Hostnames/VLANs):** `___________________________`
- **Explicitly Excluded Systems:** `___________________________`
- **Permitted Monitoring Mode:** `[ ] Passive Log Ingestion Only   [ ] Read-Only SPAN   [ ] Dry-Run SOAR Only`
- **Emergency Stop / Rollback Contact (Campus IT):** `___________________________`
- **Faculty Mentor / Department Approval:** `___________________________`
- **IT / Network Administrator Approval & Date:** `___________________________`
