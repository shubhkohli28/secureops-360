# Produce a candidate for review without changing the running agent or enrollment.
[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$Config,
  [Parameter(Mandatory)][string]$Output
)
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $Output) { throw 'Use a new output path.' }
[xml]$doc = Get-Content -LiteralPath $Config -Raw
[xml]$profile = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'agent-profile.xml') -Raw
$root = $doc.DocumentElement
if ($root.Name -ne 'ossec_config' -or !$root.client) { throw 'Expected a Windows agent configuration.' }
foreach ($entry in $profile.ossec_config.localfile) {
  $existing = @($root.localfile | Where-Object { $_.location -eq $entry.location })
  if ($existing.Count -gt 1) { throw "Duplicate channel $($entry.location)" }
  if ($existing.Count -eq 1) {
    if ($existing[0].log_format -ne 'eventchannel') { throw 'Incompatible channel format.' }
    Write-Host "Retaining existing $($entry.location) subscription. Check its query for exclusions."
  } else {
    [void]$root.AppendChild($doc.ImportNode($entry, $true))
  }
}
$checks = @($root.SelectNodes('syscheck'))
if ($checks.Count -gt 1) { throw 'Multiple syscheck blocks need manual review.' }
if (!$checks.Count) {
  [void]$root.AppendChild($doc.ImportNode($profile.ossec_config.syscheck, $true))
} else {
  if ($root.syscheck.disabled -eq 'yes') { throw 'Existing file monitoring is disabled.' }
  $watch = $profile.ossec_config.syscheck.SelectSingleNode('directories')
  $matchesFound = @($root.syscheck.SelectNodes('directories') | Where-Object { $_.InnerText -eq $watch.InnerText })
  if (!$matchesFound.Count) {
    [void]$root.syscheck.AppendChild($doc.ImportNode($watch, $true))
  } elseif ($matchesFound.Count -ne 1 -or $matchesFound[0].realtime -ne 'yes') {
    throw 'Review existing watch directory settings.'
  }
}
$stream = [IO.File]::Open($Output, 'CreateNew', 'Write', 'None')
try { $doc.Save($stream) } finally { $stream.Dispose() }
