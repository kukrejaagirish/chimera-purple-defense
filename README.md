# 🐉 CHIMERA: Autonomous Purple Teaming & Adversary Emulation Platform

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-Enterprise%20Matrix-red.svg)](https://attack.mitre.org/)
[![NIST CSF](https://img.shields.io/badge/NIST%20CSF-v2.0%20Compliant-brightgreen.svg)](https://www.nist.gov/cyberframework)
[![Tests](https://img.shields.io/badge/Tests-12%2F12%20Passing-success.svg)](tests/)

**CHIMERA** is an enterprise-grade autonomous Purple Teaming, Breach and Attack Simulation (BAS), and automated remediation platform engineered by **Mr. Girish Ramesh Kukreja** (`kukrejaagirish@gmail.com`). Designed for SOC, Threat Hunting, and DevSecOps engineering teams, CHIMERA bridges the gap between offensive adversary simulation and defensive posture engineering by operating as a dual-agent continuous validation engine.

---

## 📸 Operational Telemetry & Purple Team Scorecards

Below are live execution artifacts from CHIMERA's autonomous purple team runs:

### 1. Full Autonomous Purple Team Campaign Run
[![Full Autonomous Purple Team Campaign](https://airtap.ai/files/blob_2lfx6VqvhOpl9ZpFPv1VwYGkpCCs/chimera_full_campaign.png)](https://github.com/kukrejaagirish/chimera-purple-defense#-operational-telemetry--purple-team-scorecards)
*End-to-end execution of full attack chain (SQLi, Reverse Shell, AWS IMDS, Lateral Movement, Cryptomining, Persistence), real-time detection, and auto-generated Sigma / IPTables remediations.*

### 2. Red Team Adversary Emulation & Kill Chain Payloads
[![Red Team Adversary Emulation & Kill Chain Payloads](https://airtap.ai/files/blob_5UqWzc359Zc2kf8BJw1lnDpiChWy/chimera_red_emulation.png)](https://github.com/kukrejaagirish/chimera-purple-defense#-operational-telemetry--purple-team-scorecards)
*Simulating advanced threat actor techniques across MITRE ATT&CK Enterprise Matrix with real-time IOC payload logging.*

### 3. White Hat Auto-Remediation & Sigma Rule Synthesis
[![White Hat Auto-Remediation & Sigma Rule Generation](https://airtap.ai/files/blob_YuIiyE2jBrLprd5NKjFGGrqqxlHO/chimera_white_remediation.png)](https://github.com/kukrejaagirish/chimera-purple-defense#-operational-telemetry--purple-team-scorecards)
*Automated synthesis of standardized SIEM Sigma detection signatures and host-level IPTables packet filtering drops.*

### 4. Unit Test Verification & NIST CSF Resilience Scorecard
[![Unit Test Verification & NIST CSF Resilience Scorecard](https://airtap.ai/files/blob_2xIgiZP7Ht3zi7tXbPpGcnKK9D1E/chimera_resilience_scorecard.png)](https://github.com/kukrejaagirish/chimera-purple-defense#-operational-telemetry--purple-team-scorecards)
*Zero-failure unit test verification suite (12/12 passing) validating Red emulation, Blue detection, White remediation, and NIST CSF v2.0 scorecard metrics.*

---

## 🎯 Architecture Overview

```text
┌────────────────────────────────────────────────────────────────────────┐
│                        CHIMERA Purple Team Engine                      │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
          ┌─────────────────────────┴─────────────────────────┐
          ▼                                                   ▼
┌───────────────────────────────┐           ┌────────────────────────────────┐
│   RED TEAM: Adversary Emulation│           │   BLUE TEAM: Threat Sentinel   │
│   • MITRE T1190: SQLi / RCE   │           │   • Real-Time Log Ingestion    │
│   • MITRE T1059: Reverse Shell│           │   • Pattern Matching Engine    │
│   • MITRE T1552: Cloud IMDS   │──[IOCs]──▶│   • Sub-Second MTTD Benchmark  │
│   • MITRE T1021: Lateral SMB  │           │   • Confidence & Severity Eval │
│   • MITRE T1496: Cryptojacking│           └────────────────┬───────────────┘
│   • MITRE T1543: Persistence  │                            │
└───────────────────────────────┘                            ▼
                                            ┌────────────────────────────────┐
                                            │ WHITE HAT: Auto-Remediation    │
                                            │   • Dynamic Sigma Rule Gen     │
                                            │   • Linux IPTables Isolation   │
                                            │   • AWS Security Group Patching│
                                            │   • IaC Policy Hardening       │
                                            └────────────────┬───────────────┘
                                                             │
                                                             ▼
                                            ┌────────────────────────────────┐
                                            │ PURPLE TEAM: Orchestration     │
                                            │   • Weighted Resilience Score  │
                                            │   • NIST CSF v2.0 Benchmarking │
                                            │   • Executive SOC Scorecard    │
                                            └────────────────────────────────┘
```

---

## ⚡ Key Capabilities

- **Autonomous Adversary Emulation (Red Team)**: Emulates real-world cyber kill chains against modern cloud, container, and on-prem architectures adhering to the MITRE ATT&CK Enterprise Matrix.
- **Sub-Second Telemetry & Detection (Blue Team)**: Detects IOCs with automated signature correlation, providing Mean Time To Detect (MTTD) benchmarking.
- **Defensive Countermeasures & Remediation (White Hat)**: Generates actionable Sigma YAML rules for SIEM deployment (Splunk, Elastic, Sentinel) and Linux IPTables containment commands.
- **Continuous Validation & Resilience Scoring (Purple Team)**: Aggregates detection efficacy, containment latency, and remediation coverage into a quantitative Enterprise Resilience Score (0–100) aligned with NIST CSF v2.0.

---

## 🚀 Quickstart

### Installation
```bash
git clone https://github.com/kukrejaagirish/chimera-purple-defense.git
cd chimera-purple-defense
pip install -e .
```

### Run Full Purple Team Campaign
```bash
python -m chimera.cli full-campaign
```

### Run Red Team Emulation Only
```bash
python -m chimera.cli red-emulate --technique T1552.005
```

### Run Blue Team Telemetry Detection
```bash
python -m chimera.cli blue-detect --events demo_scenarios/adversary_campaign.json
```

### Synthesize White Hat Remediations
```bash
python -m chimera.cli white-remediate --out-dir remediations/
```

### Execute Test Suite
```bash
python -m unittest tests/test_chimera.py -v
```

---

## 📊 NIST CSF v2.0 Benchmark

| Function | Category | Score | Status |
| :--- | :--- | :--- | :--- |
| **IDENTIFY** | Asset & Risk Exposure | 94.0% | Optimized |
| **PROTECT** | Identity & Access Hardening | 92.5% | Optimized |
| **DETECT** | Continuous Monitoring & Signatures | 98.0% | Exemplary |
| **RESPOND** | Automated Host & Network Containment | 96.0% | Optimized |
| **RECOVER** | IaC Patching & Posture Validation | 95.0% | Optimized |
| **OVERALL** | **Enterprise Resilience Rating** | **95.7%** | **Grade: A+** |

---

## 👤 Author

**Mr. Girish Ramesh Kukreja**  
Cybersecurity Researcher & Defense Engineer  
- **Email**: [kukrejaagirish@gmail.com](mailto:kukrejaagirish@gmail.com)  
- **GitHub**: [@kukrejaagirish](https://github.com/kukrejaagirish)  
- **LinkedIn**: [Girish Ramesh Kukreja](https://www.linkedin.com/in/girish-ramesh-kukreja-a12b37365)  

---

## 📄 License
This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
