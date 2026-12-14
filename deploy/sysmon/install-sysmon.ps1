<#
  Install Sysmon with the Cyber Sentinel configuration, or update the configuration if Sysmon is already installed.
  Runs as SYSTEM: Group Policy computer startup script, or the install command of an Intune Win32 app.

  Put next to this script: Sysmon64.exe (from Microsoft Sysinternals, checked signature) and cybersentinel-sysmon.xml.
  Writes a short log to C:\Windows\Temp\cybersentinel-sysmon.log. Changes nothing else on the computer.
  Exit code 0 when Sysmon runs with this configuration, 1 otherwise.
#>
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$log = Join-Path $env:SystemRoot "Temp\cybersentinel-sysmon.log"
function Write-Log($text) { Add-Content -Path $log -Value ("{0:u} {1}" -f (Get-Date), $text) }

try {
    $exe = Join-Path $here "Sysmon64.exe"
    $config = Join-Path $here "cybersentinel-sysmon.xml"
    foreach ($f in $exe, $config) { if (-not (Test-Path $f)) { throw "missing $f" } }
    $sig = Get-AuthenticodeSignature $exe
    if ($sig.Status -ne "Valid" -or $sig.SignerCertificate.Subject -notmatch "O=Microsoft Corporation") {
        throw "Sysmon64.exe is not signed by Microsoft ($($sig.Status)); not installed"
    }
    $service = Get-Service -Name "Sysmon64" -ErrorAction SilentlyContinue
    if (-not $service) {
        & $exe -accepteula -i $config | Out-Null
        Write-Log "installed (exit $LASTEXITCODE)"
    } else {
        # Update only when the configuration changed: Sysmon keeps the hash of the active configuration
        $wanted = (Get-FileHash $config -Algorithm SHA256).Hash
        $marker = Join-Path $env:SystemRoot "Temp\cybersentinel-sysmon.sha256"
        $have = if (Test-Path $marker) { (Get-Content $marker -Raw).Trim() } else { "" }
        if ($have -ne $wanted) {
            & (Join-Path $env:SystemRoot "Sysmon64.exe") -c $config | Out-Null
            Write-Log "configuration updated (exit $LASTEXITCODE)"
        }
        if ($service.Status -ne "Running") { Start-Service "Sysmon64"; Write-Log "service started" }
    }
    Set-Content -Path (Join-Path $env:SystemRoot "Temp\cybersentinel-sysmon.sha256") -Value (Get-FileHash $config -Algorithm SHA256).Hash
    if ((Get-Service -Name "Sysmon64").Status -ne "Running") { throw "Sysmon64 service is not running" }
    exit 0
} catch {
    Write-Log "failed: $_"
    exit 1
}
