"""Isolated Campus SOC Simulation Profile (mirrors university topology in 10.20.10.0/24 .campus.lab).

Strictly offline/non-routable simulation data: never sends packets or probes to live iiitdwd.ac.in systems.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any


def _ts(offset_sec: int = 0) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=offset_sec)).isoformat().replace("+00:00", "Z")


CAMPUS_SIM_ASSETS: list[dict[str, Any]] = [
    {
        "hostname": "campus-portal-01.campus.lab",
        "ip_address": "10.20.10.10",
        "mac_address": "52:54:00:20:10:10",
        "os_type": "Ubuntu 24.04 LTS (Sim Web Portal)",
        "role": "campus-web-portal",
        "criticality": 2.9,
        "open_ports": [80, 443, 22],
        "services": ["nginx", "lms-portal", "wazuh-agent"],
        "status": "online",
        "is_authorized": True,
        "metadata": {"profile": "campus-soc-sim", "vlan": "sim-dmz"},
    },
    {
        "hostname": "campus-auth-sso.campus.lab",
        "ip_address": "10.20.10.20",
        "mac_address": "52:54:00:20:10:20",
        "os_type": "Linux Identity Node (Sim LDAP/SSO)",
        "role": "campus-identity-provider",
        "criticality": 3.0,
        "open_ports": [389, 636, 1812, 443],
        "services": ["keycloak-sim", "freeradius", "auditd"],
        "status": "online",
        "is_authorized": True,
        "metadata": {"profile": "campus-soc-sim", "vlan": "sim-core-iam"},
    },
    {
        "hostname": "campus-gpu-lab-01.campus.lab",
        "ip_address": "10.20.10.30",
        "mac_address": "52:54:00:20:10:30",
        "os_type": "Fedora / CUDA Compute Node (Sim)",
        "role": "student-compute-server",
        "criticality": 2.3,
        "open_ports": [22, 8888],
        "services": ["sshd", "jupyterhub", "wazuh-agent"],
        "status": "online",
        "is_authorized": True,
        "metadata": {"profile": "campus-soc-sim", "vlan": "sim-research-lab"},
    },
    {
        "hostname": "campus-win-lab-01.campus.lab",
        "ip_address": "10.20.10.40",
        "mac_address": "52:54:00:20:10:40",
        "os_type": "Windows 11 Lab Workstation (Sim)",
        "role": "campus-admin-workstation",
        "criticality": 2.1,
        "open_ports": [135, 445],
        "services": ["sysmon", "wazuh-agent"],
        "status": "online",
        "is_authorized": True,
        "metadata": {"profile": "campus-soc-sim", "vlan": "sim-workstations"},
    },
]


def campus_a_portal_sqli_cred_stuff(attacker_ip: str = "198.51.100.77") -> list[dict[str, Any]]:
    """Campus Scenario A: Portal reconnaissance + SQLi probe + credential brute force."""
    events: list[dict[str, Any]] = []
    # Recon against portal ports
    for idx, port in enumerate([21, 22, 80, 443, 3306, 5432, 8000, 8080, 8443]):
        events.append(
            {
                "timestamp": _ts(idx),
                "source": "zeek",
                "sensor": "campus-portal-01.campus.lab",
                "uid": f"CCampusPort{idx:03d}",
                "id.orig_h": attacker_ip,
                "id.resp_h": "10.20.10.10",
                "id.resp_p": port,
                "proto": "tcp",
            }
        )
    # SQLi probe
    events.append(
        {
            "timestamp": _ts(12),
            "source": "suricata",
            "host": "campus-portal-01.campus.lab",
            "event_type": "alert",
            "src_ip": attacker_ip,
            "dest_ip": "10.20.10.10",
            "dest_port": 443,
            "proto": "TCP",
            "http": {
                "hostname": "campus-portal-01.campus.lab",
                "url": "/student/grades?roll=23bcs001' UNION SELECT username,password FROM users--",
            },
            "alert": {
                "signature_id": 9000003,
                "signature": "SENTINELX Web SQL Injection Probe",
                "severity": 1,
            },
        }
    )
    return events


def campus_b_gpu_ssh_cryptominer(attacker_ip: str = "198.51.100.77") -> list[dict[str, Any]]:
    """Campus Scenario B: GPU lab SSH brute force -> login -> persistence -> cryptominer execution."""
    events: list[dict[str, Any]] = []
    for i in range(5):
        events.append(
            {
                "timestamp": _ts(i * 2),
                "source": "linux_audit",
                "host": "campus-gpu-lab-01.campus.lab",
                "source_ip": attacker_ip,
                "username": "gpu_student_sim",
                "dest_port": 22,
                "event_type": "authentication_failure",
                "severity": 6,
                "raw_log": f"Failed password for gpu_student_sim from {attacker_ip} port 4410{i} ssh2",
            }
        )
    events.append(
        {
            "timestamp": _ts(12),
            "source": "linux_audit",
            "host": "campus-gpu-lab-01.campus.lab",
            "source_ip": attacker_ip,
            "username": "gpu_student_sim",
            "dest_port": 22,
            "event_type": "authentication_success",
            "severity": 7,
            "raw_log": f"Accepted password for gpu_student_sim from {attacker_ip} port 44199 ssh2",
        }
    )
    events.append(
        {
            "timestamp": _ts(16),
            "source": "linux_audit",
            "host": "campus-gpu-lab-01.campus.lab",
            "source_ip": attacker_ip,
            "username": "gpu_student_sim",
            "process_name": "/tmp/.cache/xmrig",
            "command_line": "./xmrig -o stratum+tcp://stratum.pool.test:3333 --donate-level=1 --algo=rx/0",
            "domain": "stratum.pool.test",
            "event_type": "process_creation",
            "severity": 9,
            "raw_log": "Executed unauthorized compute process xmrig connecting to stratum.pool.test",
        }
    )
    return events


def campus_c_typosquat_phish_dns() -> list[dict[str, Any]]:
    """Campus Scenario C: Workstation resolves lookalike institutional phishing domain (RFC 2606 .test)."""
    return [
        {
            "timestamp": _ts(0),
            "source": "zeek",
            "sensor": "campus-win-lab-01.campus.lab",
            "uid": "CCampusPhish01",
            "id.orig_h": "10.20.10.40",
            "id.resp_h": "10.20.10.50",
            "id.resp_p": 53,
            "proto": "udp",
            "query": "iiitdwd-ac-in-login.phish.test",
        },
        {
            "timestamp": _ts(3),
            "source": "sysmon",
            "EventID": 1,
            "Computer": "campus-win-lab-01.campus.lab",
            "User": "CAMPUS\\student_demo",
            "SourceIp": "10.20.10.40",
            "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE",
            "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "CommandLine": "powershell.exe -NoP -W Hidden -EncodedCommand SQBuAHYAbwBrAGUALQBXAGUAYgBSAGUAcQB1AGUAcwB0AA==",
        },
    ]


def campus_d_sso_admin_priv_esc() -> list[dict[str, Any]]:
    """Campus Scenario D: Un-MFA admin login + privilege escalation on campus SSO & portal."""
    return [
        {
            "timestamp": _ts(0),
            "source": "cloud_audit",
            "host": "campus-auth-sso.campus.lab",
            "eventName": "ConsoleLogin",
            "sourceIPAddress": "203.0.113.66",
            "userIdentity": {"userName": "campus-iam-admin-sim"},
            "additionalEventData": {"MFAUsed": "No"},
        },
        {
            "timestamp": _ts(4),
            "source": "linux_audit",
            "host": "campus-auth-sso.campus.lab",
            "source_ip": "203.0.113.66",
            "username": "campus-iam-admin-sim",
            "event_type": "privilege_escalation",
            "command_line": "usermod -aG wheel campus-iam-admin-sim",
            "severity": 9,
            "raw_log": "Privilege escalation attempt: usermod -aG wheel campus-iam-admin-sim",
        },
    ]


CAMPUS_SCENARIO_REGISTRY = {
    "CAMPUS_A_portal_sqli": campus_a_portal_sqli_cred_stuff,
    "CAMPUS_B_gpu_cryptominer": campus_b_gpu_ssh_cryptominer,
    "CAMPUS_C_typosquat_phish": campus_c_typosquat_phish_dns,
    "CAMPUS_D_sso_priv_esc": campus_d_sso_admin_priv_esc,
}
