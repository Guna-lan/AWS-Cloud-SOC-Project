# AWS Cloud SOC Threat Monitoring
Offline SIEM lab on simulated CloudTrail logs. No AWS account is needed.

    pip install -r requirements.txt
    sh run_all.sh

- generator/: log simulator
- rules/: detection rules and allowlist
- engine/: SIEM engine, SOC summary, dry-run responder
- logs/, alerts/, reports/: outputs of a run
- evidence/: screenshots of your own run

Limits: the data is synthetic and the rules were written for these scenarios, so results do not measure real-world accuracy.
