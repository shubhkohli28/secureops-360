# Test only on a fresh Microsoft-hosted Windows VM. No enrollment or telemetry export.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'CI only' }
if (Get-Service WazuhSvc -ErrorAction SilentlyContinue) { throw 'Existing installation detected' }
$msi = Join-Path $env:RUNNER_TEMP 'wazuh.msi'
Invoke-WebRequest 'https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.12-1.msi' -OutFile $msi
$sig = Get-AuthenticodeSignature $msi
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Wazuh') {
    throw "Unexpected MSI signature ($($sig.Status))."
}
$proc = Start-Process msiexec.exe -ArgumentList "/i `"$msi`" /qn /norestart WAZUH_MANAGER=127.0.0.1" -Wait -PassThru
if ($proc.ExitCode -ne 0) { throw "MSI failed $($proc.ExitCode)" }
$homeDir = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent'
$cfg = Join-Path $homeDir 'ossec.conf'
$dest = Join-Path $homeDir 'candidate.xml'
New-Item -ItemType Directory -Path 'C:\SecureOpsLab\Watch' | Out-Null
& "$PSScriptRoot\Prepare-Agent.ps1" -Config $cfg -Output $dest
[xml]$merged = Get-Content $dest -Raw
if ($merged.ossec_config.client.server.address -ne '127.0.0.1') { throw 'Non-local manager' }
if (!(Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue)) {
    Write-Host 'Sysmon is absent on this runner. Only the native Security subscription will run.'
    $node = $merged.SelectSingleNode("//localfile[location='Microsoft-Windows-Sysmon/Operational']")
    [void]$node.ParentNode.RemoveChild($node)
}
$merged.Save($cfg)
try {
    Start-Service WazuhSvc
    $log = Join-Path $homeDir 'ossec.log'
    for ($i=0; $i -lt 40; $i++) {
        Start-Sleep 1
        if ((Test-Path $log) -and (Select-String -Path $log -SimpleMatch "Analyzing event log: 'Security'")) { break }
    }
    Start-Sleep 3
    if (!(Select-String -Path $log -SimpleMatch "Analyzing event log: 'Security'") -or
        (Select-String -Path $log -Pattern 'Could not EvtSubscribe.*Security|Invalid configuration')) {
        throw 'Windows Security subscription failed.'
    }
    if ((Get-Service WazuhSvc).Status -ne 'Running') { throw 'Wazuh service stopped.' }
    Write-Host 'Signed Wazuh agent running with native Security channel and isolated loopback destination.'
} finally {
    Stop-Service WazuhSvc -ErrorAction SilentlyContinue
}
