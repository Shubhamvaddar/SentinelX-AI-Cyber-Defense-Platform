"""MITRE ATT&CK Enterprise tactics and technique metadata catalog for SentinelX."""

from __future__ import annotations

MITRE_TACTICS_ORDER: list[str] = [
    "Reconnaissance",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
]

MITRE_TECHNIQUES: dict[str, dict[str, str]] = {
    "T1046": {
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "description": "Adversaries scan ports and services to discover reachable attack surfaces.",
    },
    "T1190": {
        "name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "description": "SQL injection, path traversal, or RCE probes targeting web applications.",
    },
    "T1078": {
        "name": "Valid Accounts",
        "tactic": "Initial Access",
        "description": "Use of compromised or valid credentials after brute-force or credential theft.",
    },
    "T1078.004": {
        "name": "Cloud Accounts",
        "tactic": "Initial Access",
        "description": "Unauthorized or un-MFA cloud console and IAM account usage.",
    },
    "T1059.001": {
        "name": "PowerShell",
        "tactic": "Execution",
        "description": "Encoded, obfuscated, or download-cradle PowerShell command execution.",
    },
    "T1059.004": {
        "name": "Unix Shell",
        "tactic": "Execution",
        "description": "Suspicious shell reverse-connection or scripting activity on Linux endpoints.",
    },
    "T1053.003": {
        "name": "Scheduled Task/Job: Cron",
        "tactic": "Persistence",
        "description": "Unauthorized cron job or systemd timer creation for persistence.",
    },
    "T1547.001": {
        "name": "Registry Run Keys / Startup Folder",
        "tactic": "Persistence",
        "description": "Persistence via Windows Run registry key or startup modification.",
    },
    "T1548.003": {
        "name": "Sudo and Sudo Caching",
        "tactic": "Privilege Escalation",
        "description": "Abuse or unexpected elevation via sudoers or privileged group changes.",
    },
    "T1098": {
        "name": "Account Manipulation",
        "tactic": "Persistence",
        "description": "Suspicious IAM policy attachment, user creation, or privilege assignment.",
    },
    "T1136": {
        "name": "Create Account",
        "tactic": "Persistence",
        "description": "Creation of unauthorized local or cloud user accounts.",
    },
    "T1070.004": {
        "name": "Indicator Removal: File Deletion",
        "tactic": "Defense Evasion",
        "description": "Clearing audit logs or tampering with forensic artifacts.",
    },
    "T1110.001": {
        "name": "Brute Force: Password Guessing",
        "tactic": "Credential Access",
        "description": "Repeated failed SSH, RDP, or application authentication attempts.",
    },
    "T1021.004": {
        "name": "Remote Services: SSH",
        "tactic": "Lateral Movement",
        "description": "Suspicious internal SSH pivot or lateral movement between lab hosts.",
    },
    "T1071.001": {
        "name": "Application Layer Protocol: Web Protocols",
        "tactic": "Command and Control",
        "description": "Outbound HTTP/HTTPS C2 beaconing or IOC-matched connections.",
    },
    "T1071.004": {
        "name": "Application Layer Protocol: DNS",
        "tactic": "Command and Control",
        "description": "DNS tunneling or high-entropy DGA subdomain queries.",
    },
    "T1568.002": {
        "name": "Dynamic Resolution: Domain Generation Algorithms",
        "tactic": "Command and Control",
        "description": "Algorithmically generated high-entropy domains used for C2 rendezvous.",
    },
    "T1048.003": {
        "name": "Exfiltration Over Unencrypted Non-C2 Protocol",
        "tactic": "Exfiltration",
        "description": "Large or unusual outbound DNS/TCP data transfer.",
    },
    "T1565.001": {
        "name": "Data Manipulation: Stored Data Manipulation",
        "tactic": "Impact",
        "description": "Unauthorized modification of monitored configuration or integrity-checked files.",
    },
    "T1496": {
        "name": "Resource Hijacking",
        "tactic": "Impact",
        "description": "Unauthorized use of compute/GPU lab servers for cryptocurrency mining.",
    },
    "T1566.002": {
        "name": "Phishing: Spearphishing Link",
        "tactic": "Initial Access",
        "description": "Campus users or endpoints resolving lookalike/typosquatted institutional domains.",
    },
    "T1200": {
        "name": "Hardware Additions / Rogue Asset",
        "tactic": "Initial Access",
        "description": "Unrecognized or unauthorized device appearing on the monitored network.",
    },
}
