#!/usr/bin/env bash
# CI-only disposable stack. Never point this check at a shared cluster.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]] || exit 2
lab=$(cd "$(dirname "$0")/.." && pwd)
cd "$RUNNER_TEMP"
git clone --quiet --depth 1 -b v4.14.12 https://github.com/wazuh/wazuh-docker.git suite
cd suite/single-node
[[ $(git rev-parse HEAD) == 08ed8401c0c2d15af5dbf9d165e0dfa0ff604878 ]]
# Keep the upstream sample credentials and generated private keys on the ephemeral runner.
docker compose -f generate-indexer-certs.yml run --rm generator
cat >ci.yml <<'YAML'
services:
  wazuh.manager:
    ports: !reset []
  wazuh.dashboard:
    ports: !override ["127.0.0.1:15601:5601"]
  wazuh.indexer:
    ports: !override ["127.0.0.1:19200:9200"]
YAML
export COMPOSE_PROJECT_NAME=soc-ci
export COMPOSE_FILE=docker-compose.yml:ci.yml
trap 'docker compose down -v' EXIT
docker compose up -d
docker compose exec -T wazuh.indexer cat /usr/share/wazuh-indexer/config/certs/root-ca.pem >ca.pem
auth=$(docker compose config --format json | python3 -c 'import sys,json; e=json.load(sys.stdin)["services"]["wazuh.dashboard"]["environment"]; print(e["INDEXER_USERNAME"]+":"+e["INDEXER_PASSWORD"])')
echo "::add-mask::$auth"
api() {
  curl --silent --show-error --fail-with-body --max-time 15 --cacert ca.pem -u "$auth" \
    --resolve wazuh.indexer:19200:127.0.0.1 --resolve wazuh.dashboard:15601:127.0.0.1 \
    -H 'osd-xsrf: true' "$@"
}
idx=https://wazuh.indexer:19200
dash=https://wazuh.dashboard:15601
for i in {1..48}; do
  if api "$dash/api/status" >status.json 2>/dev/null && grep -q '"green"' status.json; then break; fi
  sleep 5
done
api "$dash/api/status" >/dev/null
api -F "file=@$lab/dashboards/secureops.ndjson" "$dash/api/saved_objects/_import" >import.json
python3 - <<'PY'
import json
r=json.load(open("import.json"))
assert r["success"] and r["successCount"]==16, r
print("Imported 16 saved objects.")
PY
for slug in identity endpoint integrity; do
  api "$dash/api/saved_objects/dashboard/secureops-$slug" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert len(d["references"])==4; print(d["attributes"]["title"])'
done
python3 "$lab/dashboards/check-queries.py" "$lab/results" >seed.ndjson
api -H 'Content-Type: application/x-ndjson' --data-binary @seed.ndjson "$idx/wazuh-alerts-lab-ci/_bulk?refresh=true" | python3 -c 'import sys,json; r=json.load(sys.stdin); assert not r["errors"],r'
python3 "$lab/dashboards/check-queries.py" --queries | while IFS=$'\t' read -r expected label query; do
  n=$(api -G --data-urlencode "q=$query" "$idx/wazuh-alerts-lab-ci/_count" | python3 -c 'import json,sys;print(json.load(sys.stdin)["count"])')
  echo "$label expected $expected got $n"
  [[ "$n" == "$expected" ]]
done
LAB_AUTH="$auth" python3 "$lab/dashboards/render.py"
