# Read-only readiness checks on a dedicated, enrolled Windows lab VM.
$ErrorActionPreference = 'Stop'
$dir = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent'
if ((Get-Service WazuhSvc).Status -ne 'Running') { throw 'Start WazuhSvc first.' }
[xml]$agent = Get-Content (Join-Path $dir 'ossec.conf') -Raw
foreach ($name in 'Security','Microsoft-Windows-Sysmon/Operational') {
    if (!(Get-WinEvent -ListLog $name).IsEnabled) { throw "Channel unavailable: $name" }
    $entries = @($agent.ossec_config.localfile | Where-Object {
        $_.location -eq $name -and $_.log_format -eq 'eventchannel'
    })
    if ($entries.Count -ne 1) { throw "Review event channel subscription: $name" }
    Write-Host "Enabled: $name. Query: $($entries[0].query)"
}
if (!(Test-Path 'C:\SecureOpsLab\Watch' -PathType Container)) { throw 'Watch directory missing' }
if (!$agent.SelectSingleNode("//syscheck/directories[@realtime='yes' and text()='C:\SecureOpsLab\Watch']")) {
    throw 'Missing FIM watch'
}
$state = Join-Path $dir 'wazuh-agent.state'
if (!(Test-Path $state) -or !(Select-String -Path $state -Pattern "^status='connected'")) {
    throw 'Agent connection not confirmed. Verify enrollment in the Wazuh dashboard.'
}
Write-Host 'Agent reports connected. Confirm fresh events on the manager before closing the exercise.'
