# SentinelX — AI-Assisted Cyber Defense, SIEM & Threat Detection Platform

SentinelX is a self-hosted, modular Security Operations Center (SOC), SIEM correlation engine, threat intelligence platform, evidence-grounded AI security analyst, approval-gated SOAR orchestrator, and DFIR evidence vault built for isolated cybersecurity lab environments.

---

## Architecture

```mermaid
flowchart TD
    A["Telemetry & Sensors (Linux FIM/Auditd · Windows Sysmon · Suricata · Zeek · Cloud IAM)"] --> B["Event Normalizer (backend/correlation/normalizer.py)"]
    B --> C["Threat Intelligence Enrichment (IOC Matching & Expiration)"]
    B --> D["Sigma & Stateful Detection Engine (12 YAML Rules)"]
    C --> E["Correlation & Deduplication Engine (Multi-Stage Attack Chains)"]
    D --> E
    E --> F["Multi-Factor Risk Scoring (0–100 Explainable Breakdown)"]
    F --> G["SQLite WAL Store"]
    G --> H["Evidence-Grounded AI Analyst (Gemini / OpenAI + Offline Fallback + Injection Guard)"]
    G --> I["Approval-Gated SOAR Engine (Lab-Only Containment & Rollback)"]
    G --> J["DFIR Evidence Vault (SHA-256 Hashing & Chain of Custody)"]
    G --> K["SOC Analyst Dashboard (React + TypeScript + Tailwind · 10 Views)"]
```

Detailed documentation:
- Architecture: [architecture-v1.md](docs/architecture/architecture-v1.md)
- Lab Topology: [lab-topology.md](docs/architecture/lab-topology.md)
- Threat Model & Guardrails: [threat-model.md](docs/threat-model/threat-model.md)
- Sample Incident Report: [sample-incident-report.md](docs/reports/sample-incident-report.md)
- Campus SOC Pilot Proposal (IIIT Dharwad Mirror Profile): [iiitdwd-campus-soc-proposal.md](docs/reports/iiitdwd-campus-soc-proposal.md)

---

## Implemented Modules (1–10)

| # | Module | Implementation |
|---|---|---|
| 1 | **Asset Discovery** | Authorized RFC-1918 / loopback socket, ARP, and optional `nmap` lab discovery; rogue asset detection (`SX-RULE-012`) |
| 2 | **Security Event Collection** | Normalizers for Wazuh, Suricata `eve.json`, Zeek JSON, Windows Sysmon, Cloud Audit, plus real Fedora `psutil` + SHA-256 FIM + `journalctl` collector |
| 3 | **Detection Engine** | 14 Sigma-style YAML rules (`detection/sigma/`) supporting stateless signatures, regex, Shannon DNS entropy, sliding-window thresholds, and sequence correlation (`SX-RULE-001`..`014`) |
| 4 | **Threat Intelligence** | IP, domain, SHA-256 hash, and URL IOC database with confidence scoring, TTL expiration filtering, and false-positive allowlisting |
| 5 | **Event Correlation** | Alert deduplication (`SENTINELX_DEDUP_WINDOW_SEC`) + sliding-window correlation into multi-stage incidents (`SX-INC-YYYY-NNNN`) with chronological timelines |
| 6 | **Risk Scoring** | Transparent 0–100 multi-factor scoring (Base Severity + Asset Criticality + Confidence/Volume + TI Match + Multi-Stage Chain - FP Penalty) |
| 7 | **AI Security Analyst** | Gemini / OpenAI REST integration with deterministic offline fallback, untrusted-log prompt-injection scanner, strict `event_id` grounding filter, fact-vs-hypothesis separation, and uncertainty reporting |
| 8 | **Automated Response (SOAR)** | Playbooks (`PB-BLOCK-IP`, `PB-ISOLATE-HOST`, `PB-DISABLE-ACCOUNT`, `PB-COLLECT-DFIR`) with human-approval gates, strict lab CIDR/account safety checks, rollback, and immutable audit logs |
| 9 | **Digital Forensics (DFIR)** | Canonical forensic bundle capture, SHA-256 cryptographic hashing, tamper detection (`INTACT` / `TAMPERED`), chain-of-custody ledger, and Markdown report export |
| 10 | **SOC Dashboard** | 10-view dark React + TypeScript + Tailwind UI: Overview, Live Threats, Attack Timeline, Endpoints, Network Monitor, Threat Intel, Incident Investigation, SOAR, MITRE Coverage, Forensics & Evaluation |

---

## Technology Stack

- **Backend:** Python 3.14, FastAPI, Pydantic v2, SQLite (WAL mode), PyYAML, `psutil`, `httpx`
- **Frontend:** React 19, TypeScript, Vite, Tailwind CSS v4, Lucide Icons
- **Detection & Sensors:** Sigma YAML rules, Wazuh XML rules (`detection/rules/wazuh_local_rules.xml`), Suricata local rules (`detection/rules/suricata_local.rules`), Windows Sysmon XML (`collectors/windows/sysmon-config.xml`), Linux `auditd` rules
- **Deployment:** Docker / Podman Compose (`docker-compose.yml` + `deployment/docker/wazuh-suricata-compose.yml`)

---

## Quickstart (Local Fedora / Linux)

### 1. Configure Environment (Optional for Cloud LLM)
```bash
cp deployment/config/.env.example .env
# Optionally set GEMINI_API_KEY or OPENAI_API_KEY in .env (offline grounded mode works without keys)
```

### 2. Run Backend + Built Dashboard (Single Server)
The frontend production bundle (`frontend/dist/`) is built and served directly by FastAPI on `http://127.0.0.1:8000`:
```bash
./run.sh start
```

Or run backend and Vite dev server separately with hot reload:
```bash
./run.sh dev-backend     # http://127.0.0.1:8000 (API docs at /docs)
./run.sh dev-frontend    # http://127.0.0.1:5173
```

### 3. Container Deployment (Docker / Podman)
```bash
docker compose up --build
```
Optional external Wazuh + Suricata + Zeek sensor stack manifest (for dedicated lab nodes with >= 8 GB RAM):
```bash
docker compose -f deployment/docker/wazuh-suricata-compose.yml up -d
```

---

## Validation, Attack Scenarios & Measured Metrics

Run automated pytest suite (unit + end-to-end API + AI safety + SOAR + DFIR + FIM):
```bash
./run.sh test
```

Run the labeled evaluation benchmark (`tests/validation/benchmark_eval.py`):
```bash
./run.sh benchmark
```

### Measured Benchmark Results (Defined 8-Scenario + 20-Event Benign Suite)
Observed from `python -m tests.validation.benchmark_eval` on the local Fedora workstation:
- **Scenarios Detected:** `8 / 8` (`A` SSH Brute Force, `B` Network Recon, `C` Sysmon PowerShell, `D` FIM Violation, `E` High-Entropy DNS, `F` Multi-Stage Kill Chain, `G` Web SQLi, `H` Cloud IAM Escalation)
- **False Positives:** `0 / 20` benign baseline events (`0.0%` FPR on defined test dataset)
- **Precision / Recall / F1 (defined test set):** `1.0` / `1.0` / `1.0`
- **Median Detection Latency:** `0.197 ms` (`p95`: `0.652 ms`)
- **Ingestion Throughput:** `2,311.2` events/sec
- **Correlation Accuracy (Multi-Stage Scenario F):** `1.0`
- **SOAR Containment & DFIR Integrity:** Verified (`0.354 ms` playbook execution latency, SHA-256 `INTACT` & tamper detection verified)
- **Process Memory (RSS):** `40.05 MB`

> **Scope & Limitations:** Validation metrics above reflect controlled replay simulations and unit/E2E tests in an isolated SQLite environment rather than production enterprise traffic. External heavyweight containers (Wazuh Manager, Suricata, Zeek) are provided as Compose configurations and rule packs in `deployment/docker/`, `detection/rules/`, and `collectors/` rather than running continuously on the local workstation.

---

## Lab Safety & Disclaimer

SentinelX is designed strictly for authorized defensive security monitoring, detection engineering, and education inside isolated virtual networks (`10.10.10.0/24`, RFC 1918, RFC 5737 test ranges). Do not run attack simulations against public IPs or unauthorized systems.
