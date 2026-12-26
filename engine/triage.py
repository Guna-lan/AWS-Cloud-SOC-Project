"""Alert triage without jq: list alerts grouped by source IP and count severity."""
import json
from collections import Counter

alerts = json.load(open("alerts/soc_alerts.json"))
for a in sorted(alerts, key=lambda a: (a["source_ip"], a["time"])):
    print(f"{a['source_ip']:15} {a['time'][11:19]} {a['rule_id']} {a['severity']}")
print(dict(Counter(a["severity"] for a in alerts)))
