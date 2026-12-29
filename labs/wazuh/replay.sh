#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p results
python3 -m unittest -v
docker run --rm --ulimit nofile=655360:655360 --network none --hostname soc-manager --entrypoint /bin/bash \
  --mount "type=bind,src=$PWD,dst=/lab,readonly" \
  wazuh/wazuh-manager:4.14.12 /lab/manager.sh >results/alerts.jsonl
python3 verify.py
python3 triage.py
