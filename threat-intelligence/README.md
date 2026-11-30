# Threat Intelligence Feeds

- `feeds/lab_test_iocs.json`: Safe RFC 5737 (`198.51.100.0/24`, `203.0.113.0/24`), RFC 2606 (`.test`), and standard benign EICAR SHA-256 test indicators used during lab validation.
- `feeds/allowlist.json`: Trusted loopback, SOC management, and OS update indicators used for false-positive suppression.

Runtime management is implemented in `backend/services/threat_intel.py` and exposed at `/api/intel/*`.
