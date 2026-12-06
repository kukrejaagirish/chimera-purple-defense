"""Defensive Countermeasures & Auto-Remediation Engine (White Hat).

Translates detected adversary techniques and IOCs into automated, actionable defensive artifacts:
- Sigma Detection Signatures (SIEM-agnostic YAML)
- Host-level Linux IPTables & Netfilter Containment Rules
- Cloud AWS Security Group & IAM Boundary Hardening Policies
- Infrastructure as Code (IaC) Patch Recommendations

Author: Mr. Girish Ramesh Kukreja
"""

import uuid
from typing import Dict, List, Any


class WhiteRemediatorEngine:
    """Generates automated defensive patches and containment countermeasures."""

    def __init__(self):
        self.remediations_generated: List[Dict[str, Any]] = []

    def generate_sigma_rule(self, technique_id: str, technique_name: str, indicators: Dict[str, Any]) -> str:
        """Synthesizes a standardized Sigma YAML detection rule for SIEM ingestion."""
        rule_uuid = str(uuid.uuid4())
        ips = indicators.get("ip_addresses", [])
        paths = indicators.get("file_paths", [])

        ip_filter = "\n".join([f"            - '{ip}'" for ip in ips]) if ips else "            - '127.0.0.1'"
        path_filter = "\n".join([f"            - '*{p}*'" for p in paths]) if paths else "            - '*/malicious/*'"

        sigma_yaml = f"""title: Automated CHIMERA Defense - {technique_name}
id: {rule_uuid}
status: production
description: Auto-generated Sigma detection signature for {technique_id} ({technique_name}).
author: Mr. Girish Ramesh Kukreja (CHIMERA White Hat Defense Engine)
references:
    - https://attack.mitre.org/techniques/{technique_id.replace('.', '/')}/
logsource:
    category: process_creation
    product: linux
detection:
    selection_ip:
        dst_ip:
{ip_filter}
    selection_path:
        Image|endswith:
{path_filter}
    condition: selection_ip or selection_path
falsepositives:
    - Verified Administrative Diagnostics
level: critical
tags:
    - attack.{technique_id.lower().replace('.', '_')}
    - chimera.automated_defense
"""
        return sigma_yaml

    def generate_iptables_containment(self, indicators: Dict[str, Any]) -> List[str]:
        """Generates zero-trust Linux IPTables packet-drop rules to isolate malicious endpoints."""
        commands = []
        for ip in indicators.get("ip_addresses", []):
            if ip != "169.254.169.254":
                commands.append(f"sudo iptables -I INPUT -s {ip} -j DROP -m comment --comment 'CHIMERA-CONTAINMENT-{ip}'")
                commands.append(f"sudo iptables -I OUTPUT -d {ip} -j DROP -m comment --comment 'CHIMERA-CONTAINMENT-{ip}'")
            else:
                commands.append("sudo iptables -I OUTPUT -d 169.254.169.254/32 -p tcp --dport 80 -m owner ! --uid-owner root -j DROP -m comment --comment 'CHIMERA-BLOCK-IMDSV1'")
        return commands

    def generate_iac_remediation(self, technique_id: str) -> Dict[str, str]:
        """Provides IaC and configuration hardening recommendations."""
        playbooks = {
            "T1190": {
                "component": "Web Application Firewall (WAF)",
                "action": "Enable AWS WAFv2 Core Rule Set (CRS) and SQLi Rule Group (AWSManagedRulesSQLiRuleSet).",
                "terraform": 'resource "aws_wafv2_web_acl" "waf" {\n  rule {\n    name = "AWS-AWSManagedRulesSQLiRuleSet"\n    statement {\n      managed_rule_group_statement {\n        name = "AWSManagedRulesSQLiRuleSet"\n      }\n    }\n  }\n}'
            },
            "T1552.005": {
                "component": "AWS EC2 Metadata Service",
                "action": "Enforce IMDSv2 with HttpTokens=required and HopLimit=1 to block container credential theft.",
                "terraform": 'resource "aws_instance" "app" {\n  metadata_options {\n    http_tokens = "required"\n    http_put_response_hop_limit = 1\n    http_endpoint = "enabled"\n  }\n}'
            },
            "T1059.004": {
                "component": "Linux Host OS (AppArmor / SELinux)",
                "action": "Disable unconfined shell execution inside app containers via drop-capabilities [CAP_SYS_ADMIN, CAP_NET_RAW].",
                "terraform": 'security_context {\n  read_only_root_filesystem = true\n  capabilities {\n    drop = ["ALL"]\n  }\n}'
            }
        }
        return playbooks.get(technique_id, {
            "component": "Generic Host Hardening",
            "action": "Deploy host-based EDR sensor and apply zero-trust egress network policies.",
            "terraform": "# Apply strict egress security group rules\n egress {\n   cidr_blocks = [\"10.0.0.0/8\"]\n }"
        })

    def remediate_alert(self, alert: Dict[str, Any], event: Dict[str, Any]) -> Dict[str, Any]:
        """Synthesizes comprehensive remediation artifacts for a detected alert."""
        indicators = event.get("indicators", {})
        technique_id = alert.get("matched_technique", "T1190")
        technique_name = alert.get("technique_name", "Unknown Technique")

        sigma_rule = self.generate_sigma_rule(technique_id, technique_name, indicators)
        iptables_rules = self.generate_iptables_containment(indicators)
        iac_patch = self.generate_iac_remediation(technique_id)

        remediation_record = {
            "remediation_id": f"REM-{uuid.uuid4().hex[:8].upper()}",
            "target_alert_id": alert["alert_id"],
            "technique_id": technique_id,
            "technique_name": technique_name,
            "sigma_yaml": sigma_rule,
            "containment_firewall_commands": iptables_rules,
            "iac_hardening_patch": iac_patch,
            "status": "READY_FOR_DEPLOYMENT"
        }
        self.remediations_generated.append(remediation_record)
        return remediation_record
