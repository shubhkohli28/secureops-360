$ErrorActionPreference = 'Stop'
$work = Join-Path $env:RUNNER_TEMP 'wazuh-profile'
New-Item -ItemType Directory -Path $work | Out-Null
Set-Location $work
@'
<ossec_config>
  <client><server><address>manager.lab.invalid</address></server></client>
  <localfile><location>Security</location><log_format>eventchannel</log_format></localfile>
  <syscheck><directories>C:\Existing</directories></syscheck>
</ossec_config>
'@ | Set-Content base.xml
foreach ($source in 'base','first') {
  $target = if ($source -eq 'base') {'first'} else {'second'}
  & "$PSScriptRoot\Prepare-Agent.ps1" -Config "$work\$source.xml" -Output "$work\$target.xml"
}
[xml]$out = Get-Content second.xml -Raw
if ($out.ossec_config.localfile.Count -ne 2 -or $out.ossec_config.syscheck.directories.Count -ne 2 -or
    $out.ossec_config.client.server.address -ne 'manager.lab.invalid') { throw 'Merge failed.' }
[xml]$profile = Get-Content "$PSScriptRoot\agent-profile.xml" -Raw
[xml]$sysmon = Get-Content "$PSScriptRoot\sysmon.xml" -Raw
foreach ($entry in $profile.ossec_config.localfile) {
  # Validate XPath with the native Windows Event Log engine. Never export runner records.
  $query = [System.Diagnostics.Eventing.Reader.EventLogQuery]::new('Security',
    [System.Diagnostics.Eventing.Reader.PathType]::LogName, [string]$entry.query)
  $reader = [System.Diagnostics.Eventing.Reader.EventLogReader]::new($query)
  $reader.Dispose()
}
Write-Host 'Windows profile merge, XML and Event Log query validation passed.'
