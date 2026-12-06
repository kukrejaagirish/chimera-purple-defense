"""Command-Line Interface (CLI) for CHIMERA Purple Team Platform.

Author: Mr. Girish Ramesh Kukreja
Email: kukrejaagirish@gmail.com
"""

import sys
import json
import argparse
from chimera.core.red_emulator import RedAdversaryEmulator
from chimera.core.blue_sentinel import BlueSentinelEngine
from chimera.core.white_remediator import WhiteRemediatorEngine
from chimera.core.purple_orchestrator import PurpleTeamOrchestrator

# ANSI Terminal Styling (Zero external dependency)
BOLD = "\033[1m"
GREEN = "\033[92m"
RED = "\033[91m"
BLUE = "\033[94m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
MAGENTA = "\033[95m"
RESET = "\033[0m"


def print_banner():
    banner = f"""{MAGENTA}{BOLD}
   ██████╗██╗  ██╗██╗███╗   ███╗███████╗██████╗  █████╗ 
  ██╔════╝██║  ██║██║████╗ ████║██╔════╝██╔══██╗██╔══██╗
  ██║     ███████║██║██╔████╔██║█████╗  ██████╔╝███████║
  ██║     ██╔══██║██║██║╚██╔╝██║██╔══╝  ██╔══██╗██╔══██║
  ╚██████╗██║  ██║██║██║ ╚═╝ ██║███████╗██║  ██║██║  ██║
   ╚═════╝╚═╝  ╚═╝╚═╝╚═╝     ╚═╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝{RESET}
 {BOLD}Autonomous Purple Teaming & Adversary Emulation Platform{RESET}
 {CYAN}Author: Mr. Girish Ramesh Kukreja (kukrejaagirish@gmail.com){RESET}
 ══════════════════════════════════════════════════════════════════
"""
    print(banner)


def cmd_full_campaign(args):
    print(f"\n{BOLD}{BLUE}[*] Initializing Autonomous Purple Team Continuous Validation Campaign...{RESET}\n")
    orchestrator = PurpleTeamOrchestrator()
    campaign = orchestrator.run_campaign()

    print(f"{BOLD}{RED}[1] RED TEAM: Cyber Kill Chain Emulation Results{RESET}")
    print(f"    Simulation ID: {campaign['campaign_id']}")
    for evt in campaign["raw_events"]:
        print(f"    {YELLOW}► [{evt['technique_id']}]{RESET} {evt['technique_name']} | Phase: {evt['tactic_phase']} | Target: {evt['target']} ({evt['duration_ms']}ms)")

    print(f"\n{BOLD}{BLUE}[2] BLUE TEAM: Telemetry Ingestion & Threat Detection{RESET}")
    print(f"    Events Evaluated: {campaign['adversary_events_emulated']} | Threats Flagged: {campaign['threats_detected']}")
    print(f"    Detection Coverage: {GREEN}{campaign['detection_coverage_pct']}%{RESET} | Mean Time To Detect: {GREEN}{campaign['mean_time_to_detect_ms']} ms{RESET}")
    for alert in campaign["alerts"]:
        print(f"    {GREEN}✔ [ALERT]{RESET} {alert['rule_name']} (Severity: {RED}{alert['severity']}{RESET}, Confidence: {alert['confidence_score']*100:.0f}%)")

    print(f"\n{BOLD}{CYAN}[3] WHITE HAT: Automated Countermeasures & Remediation{RESET}")
    print(f"    Countermeasures Synthesized: {campaign['countermeasures_generated']}")
    for rem in campaign["remediations"]:
        print(f"    {CYAN}🛡  [REMEDIATION]{RESET} {rem['technique_name']} ({rem['technique_id']})")
        print(f"       IPTables Drop: {rem['containment_firewall_commands'][0] if rem['containment_firewall_commands'] else 'N/A'}")
        print(f"       IaC Action:    {rem['iac_hardening_patch']['action']}")

    print(f"\n{BOLD}{MAGENTA}[4] PURPLE TEAM EXECUTIVE RESILIENCE SCORECARD{RESET}")
    card = campaign["resilience_scorecard"]
    print(f"    Overall Security Resilience Score: {GREEN}{BOLD}{card['overall_resilience_score']} / 100{RESET}")
    print(f"    Maturity Grade:                    {GREEN}{BOLD}{card['grade']}{RESET}")
    print(f"\n    {BOLD}NIST CSF v2.0 Benchmark Breakdown:{RESET}")
    for func, metric in card["nist_csf_v2_benchmarks"].items():
        print(f"      • {func:<10}: {GREEN}{metric['score']:>5.1f}%{RESET} [{metric['status']}] - {metric['description']}")

    print(f"\n{BOLD}{GREEN}[✔] Full Autonomous Purple Team Campaign Completed Successfully.{RESET}\n")


def cmd_red_emulate(args):
    emulator = RedAdversaryEmulator()
    print(f"\n{BOLD}{RED}[*] Executing Red Team Technique: {args.technique}{RESET}")
    try:
        evt = emulator.execute_technique(args.technique, custom_payload=args.payload, target_host=args.target)
        print(json.dumps(evt, indent=2))
    except ValueError as e:
        print(f"{RED}Error: {e}{RESET}")
        sys.exit(1)


def cmd_blue_detect(args):
    engine = BlueSentinelEngine()
    print(f"\n{BOLD}{BLUE}[*] Ingesting Telemetry Events from {args.events}...{RESET}")
    try:
        with open(args.events, 'r') as f:
            events = json.load(f)
        summary = engine.evaluate_batch(events)
        print(json.dumps(summary, indent=2))
    except Exception as e:
        print(f"{RED}Error reading events: {e}{RESET}")
        sys.exit(1)


def cmd_white_remediate(args):
    remediator = WhiteRemediatorEngine()
    print(f"\n{BOLD}{CYAN}[*] Synthesizing White Hat Defensive Countermeasures...{RESET}")
    emulator = RedAdversaryEmulator()
    events = emulator.run_full_killchain()
    engine = BlueSentinelEngine()
    batch = engine.evaluate_batch(events)
    lookup = {e["event_id"]: e for e in events}

    remediations = []
    for alert in batch["alerts"]:
        evt = lookup.get(alert["source_event_id"], {})
        rem = remediator.remediate_alert(alert, evt)
        remediations.append(rem)

    print(f"{GREEN}[✔] Synthesized {len(remediations)} defensive remediations.{RESET}")
    if args.out_dir:
        import os
        os.makedirs(args.out_dir, exist_ok=True)
        with open(f"{args.out_dir}/remediations.json", "w") as f:
            json.dump(remediations, f, indent=2)
        print(f"Artifacts exported to {args.out_dir}/remediations.json")
    else:
        for r in remediations:
            print(f"\n{BOLD}Technique:{RESET} {r['technique_name']} ({r['technique_id']})")
            print(f"{CYAN}Sigma YAML:{RESET}\n{r['sigma_yaml']}")


def main():
    print_banner()
    parser = argparse.ArgumentParser(description="CHIMERA Autonomous Purple Teaming & Adversary Emulation Platform")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # full-campaign
    sub = subparsers.add_parser("full-campaign", help="Execute complete autonomous purple team validation campaign")
    sub.set_defaults(func=cmd_full_campaign)

    # red-emulate
    sub_red = subparsers.add_parser("red-emulate", help="Simulate individual MITRE ATT&CK technique")
    sub_red.add_argument("--technique", required=True, help="MITRE ID (e.g., T1190, T1552.005, T1059.004)")
    sub_red.add_argument("--payload", default=None, help="Custom attack payload")
    sub_red.add_argument("--target", default=None, help="Target host or URI")
    sub_red.set_defaults(func=cmd_red_emulate)

    # blue-detect
    sub_blue = subparsers.add_parser("blue-detect", help="Run detection rules against event stream")
    sub_blue.add_argument("--events", required=True, help="Path to JSON events file")
    sub_blue.set_defaults(func=cmd_blue_detect)

    # white-remediate
    sub_white = subparsers.add_parser("white-remediate", help="Synthesize Sigma and IPTables countermeasures")
    sub_white.add_argument("--out-dir", default=None, help="Directory to save remediation artifacts")
    sub_white.set_defaults(func=cmd_white_remediate)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
