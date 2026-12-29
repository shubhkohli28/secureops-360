#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p results
python3 -m unittest -v
docker run --rm --ulimit nofile=655360:655360 --network none --hostname soc-manager --entrypoint /bin/bash \
  --mount "type=bind,src=$PWD,dst=/lab,readonly" \
  wazuh/wazuh-manager:4.14.12 /lab/manager.sh >results/combined.jsonl
grep secureops-windows-v1 results/combined.jsonl >results/alerts.jsonl
grep secureops-sysmon-v1 results/combined.jsonl >results/sysmon.jsonl
python3 verify.py
python3 triage.py
docker run --rm --ulimit nofile=655360:655360 --network none --hostname soc-manager --entrypoint /bin/bash \
  --mount "type=bind,src=$PWD,dst=/lab,readonly" \
  wazuh/wazuh-manager:4.14.12 /lab/fim.sh >results/fim.jsonl
python3 verify_fim.py
python3 endpoint.py results/sysmon.jsonl --verify-replay >results/process-case.json
