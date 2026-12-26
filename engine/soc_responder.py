"""Dry-run containment playbook: prints actions, never calls AWS."""
import json

ACTIONS = {"CLOUD-001": "Block source IP in AWS WAF / NACL", "CLOUD-002": "Secure root: rotate password, check MFA",
           "CLOUD-003": "Detach AdministratorAccess from the user", "CLOUD-004": "Re-enable CloudTrail logging",
           "CLOUD-005": "Enable S3 Block Public Access", "CLOUD-006": "Revoke 0.0.0.0/0 rule on port 22"}
tickets = [{"ticket": f"INC-{i:03}", "rule_id": a["rule_id"], "action": ACTIONS[a["rule_id"]], "mode": "dry-run"}
           for i, a in enumerate((a for a in json.load(open("alerts/soc_alerts.json")) if a["severity"] in ("Critical", "High")), 1)]
json.dump(tickets, open("reports/containment_playbook_log.json", "w"), indent=2)
for t in tickets:
    print(f"{t['ticket']} [DRY-RUN] {t['rule_id']}: {t['action']}")
