# Connect a Windows lab endpoint

Use a dedicated Windows VM and a private Wazuh 4.14.12 manager. This procedure assumes the lab owner approves endpoint monitoring. Use a snapshot and keep configuration backups in an administrator-only folder. Do not upload actual logs or agent configuration to GitHub.

## 1. Establish collection

1. In the Wazuh dashboard choose **Deploy new agent**, select Windows, enter the private manager address and assign a unique lab name. Use the deployment command generated for that manager. Confirm the agent appears as active. Follow the [Windows deployment guide](https://documentation.wazuh.com/4.14/installation-guide/wazuh-agent/wazuh-agent-package-windows.html) for enrollment and connectivity.
2. Confirm the lab audit policy records successful user account management and security group management. The existing Security subscription normally covers 4720, 4732 and 1102. Missing source events cannot be recovered by the rules.
3. Install Microsoft [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) on a fresh lab VM with the [scoped configuration](sysmon.xml). Review the Microsoft terms and configuration before installation. Keep an existing organizational Sysmon policy intact. The profile includes process starts and network connections for tools under the dedicated Tools folder and file creation under Watch. It is intentionally narrow.
4. From an elevated PowerShell window in this directory, prepare the paths and candidate agent configuration.

```powershell
New-Item -ItemType Directory -Force -Path C:\SecureOpsLab\Watch,C:\SecureOpsLab\Tools | Out-Null
$root = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent'
$file = Join-Path $root 'ossec.conf'
$next = Join-Path $root 'secureops-candidate.xml'
.\Prepare-Agent.ps1 -Config $file -Output $next
```

Review the candidate locally. The script keeps any existing Security or Sysmon query. Check for exclusions of the required event IDs. It supports a single XML root. For multi-root configurations, merge [the profile](agent-profile.xml) manually into the existing blocks. Do not duplicate subscriptions. Preserve enrollment, shared policies and the original permissions.

## 2. Load native rules and activate

On the lab manager copy [sysmon-rules.xml](sysmon-rules.xml) to a staging directory. The three native parent IDs are 61603, 61605 and 61613. Strip the JSON fixture parents for the connected lab. Check the custom rule IDs for conflicts first. The following example targets a dedicated Linux manager. For a container, persist the file under its mounted rules directory.

```bash
sed -E 's/,(110121|110123|110125)<\/if_sid>/<\/if_sid>/' sysmon-rules.xml > native-sysmon.xml
sudo install -o root -g wazuh -m 640 native-sysmon.xml /var/ossec/etc/rules/secureops_endpoint.xml
sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager
```

On Windows, after comparing the candidate with the original, apply it to the disposable endpoint. Keep the backup until the manager confirms collection.

```powershell
$backup = Join-Path $root 'secureops-original.bak'
[IO.File]::Copy($file, $backup, $false)
Copy-Item -LiteralPath $next -Destination $file
Restart-Service WazuhSvc
.\Verify-Endpoint.ps1
```

Allow time for enrollment and the state file to update. Investigate any subscription errors in ossec.log. For rollback restore the backup, restart WazuhSvc and remove only the new manager rule file before validating and restarting the manager. Restore the VM snapshot to undo the disposable Sysmon setup.

## 3. Verify evidence

Create a new harmless text file under Watch, wait for the added event, edit it and wait for the modified event. Remove only that exercise file. Compare its before and after SHA-256 values with the manager's FIM events. For Sysmon, observe a trusted lab tool in Tools writing a report under Watch and connecting to an authorized test service. Check Event Viewer for events 1, 3 and 11, then compare the process GUID with the manager alerts. Use the supplied replay for audit clearing and group changes. No account modification or log clearing is required.

For a bounded, authorized Wazuh alerts JSON Lines export, run the following locally on the analyst machine.

```bash
python3 labs/wazuh/endpoint.py /path/to/alerts.json
```

The parser accepts Wazuh alert documents, one per line. It joins Security events by host, actor SID and member SID, and Sysmon events by host and process GUID. It skips incomplete identity chains. Protect the resulting hostnames, addresses and paths. The CLI expects decoded Wazuh JSON, not raw EVTX or a search response wrapper.
