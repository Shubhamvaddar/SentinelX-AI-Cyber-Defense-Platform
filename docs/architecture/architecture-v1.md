# SentinelX Architecture v1

## Overview
SentinelX is an AI-Assisted Cyber Defense, SIEM, Correlation, Threat Intelligence, SOAR, and DFIR Platform built for isolated cybersecurity labs on Fedora Linux.

## System Architecture

```mermaid
flowchart TD
    A["Telemetry & Sensors (Linux Audit/FIM · Windows Sysmon · Suricata · Zeek · Cloud IAM · Lab Sim)"] --> B["Normalization Pipeline (backend/correlation/normalizer.py)"]
    B --> C["Threat Intelligence Enrichment (backend/services/threat_intel.py)"]
    B --> D["Sigma & Stateful Detection Engine (detection/engine.py · 12 Rules)"]
    C --> E["Correlation & Deduplication Engine (backend/correlation/engine.py)"]
    D --> E
    E --> F["Multi-Factor Risk Scoring (backend/risk/scorer.py)"]
    F --> G["SQLite WAL Telemetry & Incident Store"]
    G --> H["Evidence-Grounded AI Analyst (Gemini / OpenAI + Offline Fallback + Injection Guard)"]
    G --> I["Approval-Gated SOAR Engine (Playbooks · Lab Guardrails · Audit Trail · Rollback)"]
    G --> J["DFIR Vault (SHA-256 Hashing · Chain of Custody · Markdown Export)"]
    G --> K["SOC Analyst Dashboard (React + Vite + Tailwind · 10 Views)"]
```

## Components
- **Backend API (`backend/main.py`, `backend/api/`):** FastAPI REST service exposing ingestion, triage, correlation, threat intel, AI investigation, SOAR, DFIR, MITRE ATT&CK matrix, and live Fedora host telemetry endpoints.
- **Detection Engine (`detection/engine.py`, `detection/sigma/`):** Evaluates 12 Sigma-style YAML rules covering stateless signature/regex/entropy checks, sliding-window thresholds, and multi-event sequences.
- **Collectors (`collectors/`):** Real Fedora Linux host/FIM collector (`psutil`, SHA-256 baseline diffing, `journalctl` sshd parser), Windows Sysmon XML config, Suricata/Zeek JSON parsers, and Linux `auditd` rules.
- **AI Security Analyst (`backend/services/ai_analyst.py`):** Scans raw logs for prompt-injection payloads, enforces strict ID grounding against verified database evidence, separates facts from hypotheses, discloses telemetry uncertainty, and supports Gemini / OpenAI APIs with automatic deterministic fallback.
- **SOAR & DFIR (`backend/services/soar.py`, `backend/services/dfir.py`):** Playbook execution gated by analyst approval and strict RFC-1918 / RFC-5737 lab CIDR guardrails, plus SHA-256 forensic bundle verification.
