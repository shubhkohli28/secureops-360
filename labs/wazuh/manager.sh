#!/usr/bin/env bash
set -eo pipefail
bash /etc/cont-init.d/0-wazuh-init >/tmp/init.log 2>&1 || { tail /tmp/init.log; exit 1; }
cd /var/ossec
install -m 640 -o root -g wazuh /lab/rules.xml etc/rules/secureops_lab.xml
install -m 640 -o root -g wazuh /lab/windows/replay-parents.xml etc/rules/secureops_1_parents.xml
install -m 640 -o root -g wazuh /lab/windows/sysmon-rules.xml etc/rules/secureops_2_endpoint.xml
touch /tmp/secureops.json
cat >>etc/ossec.conf <<'XML'
<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>/tmp/secureops.json</location>
  </localfile>
</ossec_config>
XML
bin/wazuh-analysisd -t >&2
bin/wazuh-db >&2
bin/wazuh-analysisd >&2
bin/wazuh-logcollector >&2
for i in {1..30}; do
  if grep -q '/tmp/secureops.json' logs/ossec.log; then
    sleep 2
    cat /lab/windows/sysmon.jsonl /lab/events.jsonl >>/tmp/secureops.json
    break
  fi
  sleep 1
done
for i in {1..45}; do
  if grep -q 'end-of-batch' logs/alerts/alerts.json 2>/dev/null && [[ $(grep -c secureops-windows-v1 logs/alerts/alerts.json) -ge 11 ]] && [[ $(grep -c secureops-sysmon-v1 logs/alerts/alerts.json) -ge 8 ]]; then
    sleep 2
    grep -E "secureops-(windows|sysmon)-v1" logs/alerts/alerts.json
    exit 0
  fi
  sleep 1
done
grep -E "secureops-sysmon-v1" logs/alerts/alerts.json >&2 || true
tail -40 logs/ossec.log >&2
exit 1
