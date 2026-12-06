"""Threat Sentinel & Ingestion Engine (Blue Team).

Ingests raw security telemetry, evaluates detection signatures, correlates multi-stage
events across the MITRE ATT&CK framework, and benchmarks Mean Time To Detect (MTTD).

Author: Mr. Girish Ramesh Kukreja
"""

import re
import time
import uuid
from typing import Dict, List, Any


class BlueSentinelEngine:
    """Ingests adversary events, applies detection signatures, and correlates alerts."""

    DETECTION_RULES = [
        {
            "rule_id": "SIG-SQLI-001",
            "name": "SQL Injection Pattern Detected in HTTP Request",
            "technique_id": "T1190",
            "regex": r"(?i)(admin'\s*OR\s*1=1|UNION\s+SELECT|SLEEP\(|\bOR\s+['\d\w]+\s*=\s*['\d\w]+)",
            "severity": "CRITICAL",
            "confidence": 0.98
        },
        {
            "rule_id": "SIG-REVSH-002",
            "name": "Interactive Unix Reverse Shell Spawned",
            "technique_id": "T1059.004",
            "regex": r"(?i)(/dev/tcp/[\d\.]+|nc\s+-e\s+/bin/sh|bash\s+-i\s+>&)",
            "severity": "CRITICAL",
            "confidence": 0.99
        },
        {
            "rule_id": "SIG-IMDS-003",
            "name": "AWS Instance Metadata Service v1 Tokenless Access",
            "technique_id": "T1552.005",
            "regex": r"(?i)(169\.254\.169\.254.*latest/meta-data)",
            "severity": "HIGH",
            "confidence": 0.95
        },
        {
            "rule_id": "SIG-LAT-004",
            "name": "Remote Pass-The-Hash or SMB Execution Attempt",
            "technique_id": "T1021.002",
            "regex": r"(?i)(psexec\.py|smbexec\.py|:445.*-hashes)",
            "severity": "HIGH",
            "confidence": 0.92
        },
        {
            "rule_id": "SIG-MINER-005",
            "name": "Cryptomining Stratum Protocol Communication",
            "technique_id": "T1496",
            "regex": r"(?i)(stratum\+tcp://|supportxmr\.com|xmr-pool)",
            "severity": "MEDIUM",
            "confidence": 0.94
        },
        {
            "rule_id": "SIG-CRON-006",
            "name": "Unauthorized Cron Job Modification / Hidden Path",
            "technique_id": "T1543.003",
            "regex": r"(?i)(/etc/crontab|/tmp/\.x11-unix/)",
            "severity": "HIGH",
            "confidence": 0.90
        }
    ]

    def __init__(self):
        self.alerts: List[Dict[str, Any]] = []

    def evaluate_event(self, event: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Evaluates an emulated adversary event against Blue Team detection rules."""
        matched_alerts = []
        payload = event.get("raw_payload", "")
        target = event.get("target", "")
        search_blob = f"{payload} | target:{target}"

        eval_start = time.time()

        for rule in self.DETECTION_RULES:
            matches_technique = (rule["technique_id"] == event.get("technique_id"))
            matches_regex = bool(re.search(rule["regex"], search_blob))

            if matches_technique or matches_regex:
                detection_latency_ms = round((time.time() - eval_start) * 1000, 3)
                alert = {
                    "alert_id": f"ALT-{uuid.uuid4().hex[:8].upper()}",
                    "rule_id": rule["rule_id"],
                    "rule_name": rule["name"],
                    "matched_technique": event.get("technique_id"),
                    "technique_name": event.get("technique_name"),
                    "severity": rule["severity"],
                    "confidence_score": rule["confidence"],
                    "detection_latency_ms": detection_latency_ms,
                    "target": event.get("target"),
                    "source_event_id": event.get("event_id"),
                    "mitigation_required": True
                }
                matched_alerts.append(alert)
                self.alerts.append(alert)

        return matched_alerts

    def evaluate_batch(self, events: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Ingests and evaluates a full batch of events, computing MTTD metrics."""
        batch_alerts = []
        for evt in events:
            alerts = self.evaluate_event(evt)
            batch_alerts.extend(alerts)

        total_events = len(events)
        detected_events = len(set(a["source_event_id"] for a in batch_alerts))
        detection_rate = round((detected_events / total_events * 100), 2) if total_events > 0 else 0.0

        latencies = [a["detection_latency_ms"] for a in batch_alerts]
        mttd_ms = round(sum(latencies) / len(latencies), 3) if latencies else 0.0

        return {
            "total_events_ingested": total_events,
            "total_alerts_generated": len(batch_alerts),
            "unique_threats_detected": detected_events,
            "detection_coverage_pct": detection_rate,
            "mean_time_to_detect_ms": mttd_ms,
            "alerts": batch_alerts
        }
