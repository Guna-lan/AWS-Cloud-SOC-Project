"""Summarise alerts and draw charts."""
import json
from collections import Counter
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

alerts = json.load(open("alerts/soc_alerts.json"))
sev = Counter(a["severity"] for a in alerts)
ip, n = Counter(a["source_ip"] for a in alerts).most_common(1)[0]
print("Total alerts:", len(alerts))
for s in ["Critical", "High", "Medium"]:
    print(f"  {s}: {sev[s]}")
print(f"Top source IP: {ip} ({n} alerts)")
plt.bar(list(sev), list(sev.values())); plt.title("Alerts by severity"); plt.tight_layout()
plt.savefig("reports/severity.png", dpi=150); plt.close()
plt.figure(figsize=(8, 3.5))
plt.scatter(pd.to_datetime([a["time"] for a in alerts]), [a["rule_id"] for a in alerts])
plt.title("Attack timeline (UTC)"); plt.gcf().autofmt_xdate(); plt.tight_layout()
plt.savefig("reports/timeline.png", dpi=150)
print("Charts saved in reports/")
