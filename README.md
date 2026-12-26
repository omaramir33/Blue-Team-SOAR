# Blue-Team-SOAR

Vendor-Agnostic Blue Team Monitoring and Automated Response Lab

A Blue Team project demonstrating centralized security log collection, normalization, detection, alerting, and automated incident response using FortiGate, Windows Active Directory, and a custom SOAR pipeline.

---

**Project Overview**

This project implements an end-to-end Blue Team monitoring and response environment in an isolated VirtualBox lab.

The system collects firewall and Windows security events, converts them into a unified format, detects suspicious activity using configurable rules, and triggers automated containment or administrator-approved response actions.

**Lab Architecture**

| Component | IP Address | Role |
|---|---|---|
| FortiGate port1 | NAT/WAN | External connectivity |
| FortiGate port2 | 192.168.10.1/24 | External network |
| FortiGate port3 | 192.168.20.1/24 | Corporate LAN |
| Attacker VM | 192.168.10.10 | Attack simulation |
| DC01 | 192.168.20.10 | Active Directory and DNS |
| SOAR Server | 192.168.20.50 | Log collection and response |
| Windows Clients | 192.168.20.x | Domain-connected endpoints |

Active Directory domain: corp.local

NetBIOS name: CORP

**Firewall Configuration**

FortiGate-VM64 running FortiOS 7.6 provides network segmentation and traffic control.

The lab includes:

- DENY-SOAR-Blocklist: Blocks destinations added to the SOC_Blocklist address group.
- LAN-to-ext_net: Allows controlled corporate-to-external lab traffic.
- LAN-to-WAN-Restricted: Allows selected outbound services with NAT.

The SOAR integration updates the existing blocklist without creating or modifying firewall policies.

**SOAR Pipeline**

The project follows this workflow:

1. Collect firewall and Windows event logs.
2. Normalize incoming logs into a unified JSONL format.
3. Process normalized events through a configurable detection engine.
4. Match events against custom YAML detection rules.
5. Generate structured alerts.
6. Trigger the appropriate response workflow.

**Log Sources**

Windows Security Events:

4624, 4625, 4688, 4648, 4672, 4768, 4769, 4771, 4776.

Sysmon Events:

1, 3, 10, 11, 22.

FortiGate logs are collected using Syslog over UDP port 514. Its default key-value format is normalized into the common event structure.

**Detection and Response**

The detection engine supports user-defined YAML rules rather than relying on predefined attack-specific detections.

Supported response workflows include:

FortiGate Containment:
- Validate suspicious IP addresses.
- Check protected IP allowlists.
- Create or update firewall address objects.
- Add addresses to SOC_Blocklist.
- Optionally clear matching active sessions.
- Verify containment and record the action in audit logs.

Active Directory Response:
- Generate an account-response request.
- Require administrator approval before disabling an account.
- Validate authorization and protected-account restrictions.
- Execute approved actions using a least-privilege service account.
- Record approval decisions and execution results.
- Support a separate account re-enablement workflow.

**Attack Scenarios**

The lab demonstrates five controlled attack scenarios:

1. Reverse Shell and Command-and-Control.
2. DNS Tunneling.
3. Password Spraying.
4. Credential Dumping.
5. Pass-the-Hash.

Each scenario is used to evaluate log collection, event normalization, detection, alert generation, and the relevant response workflow.

**Repository Structure**

```text
Blue-Team-SOAR/
├── config/
├── src/
│   ├── collector/
│   ├── normalizer/
│   ├── detection/
│   ├── response/
│   └── integrations/
├── rules/
├── data/
│   └── samples/
├── tests/
├── docs/
├── screenshots/
├── .env.example
├── .gitignore
├── requirements.txt
└── README.md
```

**Installation**

Clone the repository:

```bash
git clone https://github.com/omaramir33/Blue-Team-SOAR.git
cd Blue-Team-SOAR
```

Create and activate a virtual environment:

```bash
python -m venv venv
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Configure environment variables using `.env.example` and provide the required lab integration settings.

**Security Considerations**

- The environment is designed for isolated lab use.
- Credentials and API tokens must not be committed.
- Sensitive firewall configurations and unredacted logs must not be published.
- Use sanitized logs and synthetic samples when sharing evidence.
- Response actions should use restricted service accounts and approval controls where required.



**Disclaimer**

This project is intended for cybersecurity education, authorized testing, and defensive security research in an isolated lab environment.
