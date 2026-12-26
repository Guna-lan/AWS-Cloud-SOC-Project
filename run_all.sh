#!/bin/sh
set -e
mkdir -p logs alerts reports
python3 generator/simulate_cloudtrail.py
python3 engine/siem_engine.py --validate-only
python3 engine/siem_engine.py
python3 engine/siem_engine.py --compare
python3 engine/triage.py
python3 engine/soc_report.py
python3 engine/soc_responder.py
