"""Simulated CloudTrail v1.08 logs: benign traffic, risky CI/CD activity, six attacks."""
import argparse, json, random
from datetime import datetime, timedelta, timezone

START = datetime(2026, 12, 8, tzinfo=timezone.utc)
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"

def event(sec, source, name, ip, user, params=None, error=None, utype="IAMUser"):
    identity = {"type": utype, "arn": "arn:aws:iam::111122223333:" + ("root" if utype == "Root" else "user/" + user)}
    if utype != "Root":
        identity["userName"] = user
    e = {"eventVersion": "1.08", "eventTime": (START + timedelta(seconds=sec)).strftime("%Y-%m-%dT%H:%M:%SZ"),
         "eventSource": source + ".amazonaws.com", "eventName": name, "awsRegion": "us-east-1",
         "sourceIPAddress": ip, "userIdentity": identity, "requestParameters": params or {}}
    if error:
        e["errorMessage"] = error
    return e

def ssh(group):
    return {"groupId": group, "ipPermissions": {"items": [{"fromPort": 22, "toPort": 22, "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}

def build(seed):
    r = random.Random(seed)
    benign = [("ec2", "DescribeInstances"), ("s3", "GetObject"), ("s3", "ListBuckets"), ("signin", "ConsoleLogin")]
    events = []
    for _ in range(487):
        source, name = r.choice(benign)
        events.append(event(r.randrange(86400), source, name, f"203.0.113.{r.randint(10, 200)}", r.choice(["alice", "bob", "carol"])))
    for i in range(13):  # approved automation that looks risky (tuning test data)
        when, ip = r.randrange(86400), "203.0.113.25"
        if i % 2:
            events.append(event(when, "iam", "AttachUserPolicy", ip, "ci-deploy-bot", {"policyArn": ADMIN, "userName": "build-user"}))
        else:
            events.append(event(when, "ec2", "AuthorizeSecurityGroupIngress", ip, "ci-deploy-bot", ssh("sg-0ci000001")))
    for i in range(12):
        events.append(event(36000 + i * 15, "signin", "ConsoleLogin", "45.155.205.91", "admin", error="Failed authentication"))
    bad = "185.220.101.44"
    events += [
        event(39600, "signin", "ConsoleLogin", "91.214.124.18", "root", utype="Root"),
        event(50400, "iam", "AttachUserPolicy", bad, "dev-intern-02", {"policyArn": ADMIN, "userName": "dev-intern-02"}),
        event(50520, "cloudtrail", "StopLogging", bad, "dev-intern-02", {"name": "org-trail"}),
        event(50700, "s3", "PutBucketAcl", bad, "dev-intern-02", {"bucketName": "corp-finance-backups", "acl": "public-read"}),
        event(54000, "ec2", "AuthorizeSecurityGroupIngress", bad, "dev-intern-02", ssh("sg-0a91f4c2")),
    ]
    return sorted(events, key=lambda e: e["eventTime"])

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--output", default="logs/simulated_cloudtrail.json")
    a = p.parse_args()
    events = build(a.seed)
    with open(a.output, "w") as f:
        json.dump({"Records": events}, f, indent=1)
    print(f"Wrote {len(events)} events to {a.output} (seed {a.seed})")
    print("Background: 500 (includes 13 risky CI/CD events). Attack events: 17 in 6 scenarios.")
