"""Normalise CloudTrail records, apply YAML rules, write alerts."""
import argparse, ipaddress, json
import pandas as pd
import yaml

def load(path):
    rows = []
    for e in json.load(open(path))["Records"]:
        who = e.get("userIdentity", {})
        rows.append({"time": e["eventTime"], "eventName": e["eventName"], "source_ip": e["sourceIPAddress"],
                     "userName": who.get("userName") or who.get("arn", "unknown"), "userType": who.get("type"),
                     "errorMessage": e.get("errorMessage", ""), "params": json.dumps(e.get("requestParameters", {}))})
    df = pd.DataFrame(rows)
    df["time"] = pd.to_datetime(df["time"], utc=True)
    return df.sort_values("time").reset_index(drop=True)

def load_rules(path):
    rules = yaml.safe_load(open(path))["rules"]
    for r in rules:
        missing = {"id", "title", "severity", "mitre_attack", "condition"} - set(r)
        if missing:
            raise ValueError(f"Rule {r.get('id')} is missing {missing}")
    return rules

def allowed(row, rule_id, allow):
    return any(row.userName == a["userName"] and rule_id in a["rules"]
               and ipaddress.ip_address(row.source_ip) in ipaddress.ip_network(a["cidr"]) for a in allow)

def detect(df, rules, allow=(), dedup=True):
    alerts = []
    for rule in rules:
        m = df
        for key, value in rule["condition"].items():
            m = m[m[key] == value]
        if "contains" in rule:
            m = m[m["params"].str.contains(rule["contains"], regex=False)]
        t = rule.get("threshold")
        for ip, group in m.groupby("source_ip"):
            last = None
            for row in group.itertuples():
                window = pd.Timedelta(minutes=t["window_minutes"]) if t else None
                count = int(group["time"].between(row.time - window, row.time).sum()) if t else 1
                if (t and count < t["count"]) or allowed(row, rule["id"], allow):
                    continue
                if t and dedup and last is not None and row.time - last <= window:
                    last = row.time
                    continue
                last = row.time
                alerts.append({"time": row.time.isoformat(), "rule_id": rule["id"], "title": rule["title"],
                               "severity": rule["severity"], "mitre_attack": rule["mitre_attack"],
                               "source_ip": ip, "user": row.userName})
    return sorted(alerts, key=lambda a: a["time"])

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--input", default="logs/simulated_cloudtrail.json")
    p.add_argument("--rules", default="rules/cloud_rules.yaml")
    p.add_argument("--allowlist", default="rules/allowlist.yaml")
    p.add_argument("--output", default="alerts/soc_alerts.json")
    p.add_argument("--validate-only", action="store_true")
    p.add_argument("--compare", action="store_true")
    a = p.parse_args()
    df, rules = load(a.input), load_rules(a.rules)
    print(f"Loaded {len(df)} events and {len(rules)} rules")
    if a.validate_only:
        raise SystemExit
    allow = yaml.safe_load(open(a.allowlist))["allow"]
    tuned = detect(df, rules, allow)
    if a.compare:
        raw = detect(df, rules, dedup=False)
        listed = detect(df, rules, allow, dedup=False)
        print(f"Untuned alerts:              {len(raw)}")
        print(f"Removed by allowlist:        {len(raw) - len(listed)}")
        print(f"Removed by de-duplication:   {len(listed) - len(tuned)}")
        print(f"Tuned alerts:                {len(tuned)}")
        print(f"Alert volume reduction:      {100 * (len(raw) - len(tuned)) / len(raw):.1f}%")
        print(f"Attack rules still firing:   {len({x['rule_id'] for x in tuned})} of {len(rules)}")
    else:
        json.dump(tuned, open(a.output, "w"), indent=2)
        for x in tuned:
            print(f"[{x['severity']:8}] {x['rule_id']} {x['title']} ({x['source_ip']})")
        print(f"{len(tuned)} alerts written to {a.output}")
