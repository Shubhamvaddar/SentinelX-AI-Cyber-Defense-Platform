# SentinelX Isolated Lab Topology & Host Baseline

## Host Environment
- **Primary SOC & Development Host:** Fedora Linux 44 (Workstation Edition), Intel Core i7-13620H (10 cores / 16 threads), 15 GiB RAM, Python 3.14, Podman 5.8.9, Node.js v22.
- **Existing Kali VM:** `boxes-unknown-2` (QCOW2 25 GiB virtual / 18.9 GiB actual, attached to `virbr0`, shut off by default).

## Lab Addressing Plan

| Hostname | Proposed Lab IP | Role | Telemetry / Sensors |
|---|---|---|---|
| `fedora-soc-host` | `10.10.10.10` | Primary SOC Server, FastAPI Backend, Dashboard | Local `psutil`, FIM SHA-256 monitor, `journalctl` |
| `sentinel-linux-01` | `10.10.10.20` | Linux Endpoint Target | Wazuh Agent, `auditd`, Suricata/Zeek sensor |
| `sentinel-win-01` | `10.10.10.30` | Windows Endpoint Target | Wazuh Agent, Sysmon (EID 1, 3, 11, 12, 13, 22) |
| `sentinel-attacker` | `10.10.10.40` | Controlled Security Simulation (Kali VM) | Reproducible attack simulation scripts |

## Network Isolation Rules
1. All attack simulations and SOAR containment tests are restricted to isolated virtual interfaces (`virbr0` / internal bridge) and RFC 1918 / RFC 5737 (`198.51.100.0/24`, `203.0.113.0/24`) test addresses.
2. Public IPs and protected SOC management addresses (`127.0.0.1`, `10.10.10.10`) are enforced as out-of-bounds by `backend/config.py` and rejected by asset scanning and SOAR playbooks (`blocked_by_policy`).
