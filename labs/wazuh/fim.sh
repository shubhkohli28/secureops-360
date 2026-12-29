#!/usr/bin/env bash
# Runs only inside the throwaway, network-isolated Wazuh manager.
set -eo pipefail
bash /etc/cont-init.d/0-wazuh-init >/tmp/init.log 2>&1 || { tail /tmp/init.log >&2; exit 1; }
cd /var/ossec
mkdir /secureops-watch
# Limit the baseline to our empty exercise directory.
sed -i '/<syscheck>/,/<\/syscheck>/d; /<rootcheck>/,/<\/rootcheck>/d' etc/ossec.conf
cat >>etc/ossec.conf <<'XML'
<ossec_config>
  <rootcheck><disabled>yes</disabled></rootcheck>
  <syscheck>
    <disabled>no</disabled>
    <scan_on_start>yes</scan_on_start>
    <frequency>3600</frequency>
    <alert_new_files>yes</alert_new_files>
    <directories check_all="yes" realtime="yes">/secureops-watch</directories>
  </syscheck>
</ossec_config>
XML
sed -E 's/,(110121|110123|110125)<\/if_sid>/<\/if_sid>/' /lab/windows/sysmon-rules.xml >etc/rules/secureops_endpoint.xml
bin/wazuh-analysisd -t >&2
bin/wazuh-db >&2
bin/wazuh-analysisd >&2
bin/wazuh-syscheckd >&2
wait_for() {
  for i in {1..45}; do
    if grep -Eq "$1" "$2" 2>/dev/null; then return; fi
    sleep 1
  done
  echo "Missing $1" >&2
  tail -25 logs/ossec.log >&2
  exit 1
}
wait_for 'Real-time file integrity monitoring started|File integrity monitoring scan ended' logs/ossec.log
sleep 3
file=/secureops-watch/policy.txt
alerts=logs/alerts/alerts.json
printf 'owner=blue\n' > "$file"
wait_for '"event":"added"' "$alerts"
printf 'review=required\n' >> "$file"
wait_for '"event":"modified"' "$alerts"
rm "$file"
wait_for '"event":"deleted"' "$alerts"
grep -F "$file" "$alerts"
